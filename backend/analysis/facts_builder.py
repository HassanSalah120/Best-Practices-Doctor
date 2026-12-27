"""
Facts Builder

Extracts raw facts from source files using Tree-sitter AST parsing.
This module builds the Facts object that represents the codebase.
"""
import contextlib
import fnmatch
import logging
import posixpath
import re
import threading
import time
from collections.abc import Generator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from core.hashing import fast_hash_hex
from core.path_utils import normalize_rel_path
from core.project_inventory import DEFAULT_MAX_FILES, discover_project_files, inventory_paths
from core.source_store import read_text_cached
from core.test_detection import is_test_like_path
from analysis.collectors import (
    BladeCollector,
    JsCollector,
    PhpCollector,
    SidecarCollector,
)
from schemas.facts import (
    AssocArrayLiteral,
    BladeQuery,
    BladeRawEcho,
    BroadcastChannelDefinition,
    ClassConstAccess,
    ClassInfo,
    ConfigUsage,
    DuplicateBlock,
    EnvUsage,
    FactEvidence,
    Facts,
    FactStatus,
    FqcnReference,
    MethodInfo,
    MigrationForeignKeyDefinition,
    MigrationIndexDefinition,
    MigrationTableChange,
    ModelAttributeConfig,
    QueryUsage,
    ReactComponentInfo,
    RelationAccess,
    RouteInfo,
    StringLiteral,
    StringOccurrence,
    UseImport,
    ValidationUsage,
)
from schemas.project_type import ProjectInfo

logger = logging.getLogger(__name__)

# The Python Tree-sitter bindings expose native grammar modules. Although each
# worker owns its parser, some grammar/binding combinations can segfault when
# parser construction, parsing, and query traversal overlap across threads
# (observed on Linux/Python 3.12). Keep filesystem and regex work parallel while
# serializing the native AST section across builders and worker threads.
_TREE_SITTER_NATIVE_LOCK = threading.RLock()

_PHP_SOURCE_SUFFIXES = frozenset({".php", ".inc", ".phtml", ".php3", ".php4", ".php5"})
_JS_SOURCE_SUFFIXES = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts"})
_AUXILIARY_TEXT_SUFFIXES = frozenset(
    {
        ".css",
        ".scss",
        ".sass",
        ".less",
        ".html",
        ".htm",
        ".json",
        ".lock",
        ".yaml",
        ".yml",
        ".toml",
        ".xml",
    },
)
_AUXILIARY_TEXT_NAMES = frozenset(
    {
        ".env.example",
        ".env.production",
        ".env.prod",
        ".gitignore",
        "artisan",
        "composer.json",
        "composer.lock",
        "dockerfile",
        "procfile",
        "package.json",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "pnpm-lock.yml",
    },
)


@dataclass
class BuildProgress:
    """Progress tracking for facts building."""
    total_files: int = 0
    files_processed: int = 0
    current_file: str = ""
    errors: list[str] = field(default_factory=list)


class FactsBuilder:
    """
    Builds Facts from source code using AST parsing.

    This is the core analysis engine that extracts raw data:
    - Classes and methods
    - Call sites and imports
    - Routes, queries, validations
    - Duplicate code blocks
    - String literals (enum candidates)
    - React components
    """

    def __init__(
        self,
        project_info: ProjectInfo,
        ignore_patterns: list[str] | None = None,
        cancellation_check: callable = None,
        max_file_size_kb: int | None = None,
        max_files: int | None = None,
        context_overrides: dict | None = None,
        context_matrix = None,
    ):
        self.project_info = project_info
        self.project_path = Path(project_info.root_path).resolve()
        # Always ignore well-known build/vendor dirs for safety, even if a user edits the ruleset
        # and accidentally removes them (scanning vendor/node_modules is both noisy and slow).
        mandatory_ignores = [
            "**/vendor/**",
            "**/node_modules/**",
            "**/bower_components/**",
            "**/composer/vendor/**",
            "**/__pycache__/**",
            "storage/**",
            "bootstrap/cache/**",
            "bootstrap/ssr/**",
            "public/build/**",
            "public/dist/assets/**",
            ".git/**",
            "**/.bpdoctor/**",
            "**/.agents/**",
            "*.min.js",
            "*.min.css",
            # Laravel seeders are often intentionally imperative/noisy and aren't representative
            # of app architecture quality.
            "database/seeders/**",
            "database/seeds/**",
            # Framework generated: migrations/factories are often noisy and don't reflect app architecture.
            "database/migrations/**",
            "database/factories/**",
        ]

        default_ignores = [
            *mandatory_ignores,
            "tests/**",
            "**/tests/**",
        ]

        raw = list(ignore_patterns) if ignore_patterns else default_ignores
        # Deduplicate while preserving order.
        seen: set[str] = set()
        merged: list[str] = []
        for p in [*raw, *mandatory_ignores]:
            if not p:
                continue
            if p in seen:
                continue
            seen.add(p)
            merged.append(p)
        self.ignore_patterns = merged
        self.cancellation_check = cancellation_check
        self.max_file_size_kb = int(max_file_size_kb) if max_file_size_kb is not None else 500
        self.max_files = int(max_files) if max_files is not None else 5000
        self._context_overrides = dict(context_overrides or {})
        self._context_matrix = context_matrix

        # Compile ignore patterns
        import pathspec
        self._ignore_spec = pathspec.GitIgnoreSpec.from_lines(self.ignore_patterns) or None

        # Tree-sitter parsers (thread-local lazy load)
        self._lock = threading.RLock()
        self._local = threading.local()

        # Build state
        self.progress = BuildProgress()
        technical_project_type = str(
            getattr(getattr(self.project_info, "project_type", None), "value", "")
            or getattr(self.project_info, "project_type", "")
            or "",
        )
        self._facts = Facts(
            project_path=str(self.project_path),
            framework_project_type=technical_project_type,
            npm_packages=dict(getattr(self.project_info, "npm_packages", {}) or {}),
        )
        self._facts._frontend_symbol_graph = {"files": {}, "edges": []}
        self._registered_files: set[str] = set()
        self._project_inventory: list[str] | None = None
        self._migration_sources: dict[str, str] = {}
        self._capped_out_files: set[str] = set()

        # Project-level quality gate signals (do not depend on ignore globs).
        try:
            self._facts.has_tests = bool(getattr(self.project_info, "has_tests", False))
        except Exception:
            self._facts.has_tests = False
        self._facts.test_files_count = 0
        self._facts.test_files = []

        # Token hashing for duplicate detection.
        # hash -> [(file, start_line, end_line, snippet, token_count, method_key, start_token_idx)]
        self._token_hashes: dict[str, list[tuple[str, int, int, str, int, str, int]]] = {}

        # Phase 11: token-window based duplication (shingles/chunks) with per-file duplication percent.
        # We keep the stored values in `_token_hashes` but enrich occurrences with method+token offsets:
        #   (file, start_line, end_line, snippet, token_count, method_key, start_token_idx)
        self._dup_method_token_counts: dict[str, int] = {}  # method_key -> token_count
        self._dup_method_file: dict[str, str] = {}          # method_key -> file_path
        self._dup_chunk_size: int = 50
        self._dup_step: int = 25

        # Language collectors
        self.blade_collector = BladeCollector(self)
        self.js_collector = JsCollector(self)
        self.sidecar_collector = SidecarCollector(self)
        self.php_collector = PhpCollector(self)

    def _count_test_files(self) -> int:
        """Count test files across backend and frontend test conventions."""
        return len(self._collect_test_files())

    def _collect_test_files(self, cap: int = 10_000) -> list[str]:
        """Record test targets even when generic production scanning ignores them."""
        found: list[str] = []
        try:
            for rel_path in self._get_project_inventory():
                path = self.project_path / Path(rel_path)
                if path.name.lower() in {"phpunit.xml", "phpunit.xml.dist", "pest.php"}:
                    continue
                if is_test_like_path(rel_path):
                    found.append(normalize_rel_path(rel_path))
                    if len(found) >= cap:
                        break
        except Exception:
            return []
        return sorted(set(found))

    def _get_project_inventory(self) -> list[str]:
        """Reuse detector discovery or perform one fallback walk."""
        if self._project_inventory is not None:
            return list(self._project_inventory)
        discovered = list(getattr(self.project_info, "discovered_files", []) or [])
        self._project_inventory = sorted(set(discovered or discover_project_files(self.project_path)))
        return list(self._project_inventory)

    def _select_scan_files(self) -> list[Path]:
        """Select supported, non-ignored, size-bounded files from one inventory."""
        selected: list[Path] = []
        skipped_ignored = 0
        skipped_large = 0
        for _rel_path, path in inventory_paths(self.project_path, self._get_project_inventory()):
            suffix = path.suffix.lower()
            if suffix not in _PHP_SOURCE_SUFFIXES | _JS_SOURCE_SUFFIXES and not self._is_auxiliary_scan_file(path):
                continue
            if self._is_ignored(path):
                skipped_ignored += 1
                continue
            try:
                max_bytes = self._max_scan_bytes(path)
                if max_bytes and path.stat().st_size > max_bytes:
                    skipped_large += 1
                    continue
            except OSError:
                continue
            selected.append(path)
        selected.sort(key=lambda path: normalize_rel_path(str(path.relative_to(self.project_path))).lower())
        self._facts.analysis_stats.update(
            {
                "inventory_files": len(self._get_project_inventory()),
                "inventory_limit_reached": len(self._get_project_inventory()) >= DEFAULT_MAX_FILES,
                "files_ignored": skipped_ignored,
                "files_over_size_limit": skipped_large,
            },
        )
        return selected

    def _max_scan_bytes(self, file_path: Path) -> int:
        """Use bounded but practical limits for source and generated manifests."""
        configured = max(0, int(self.max_file_size_kb or 0) * 1024)
        name = file_path.name.lower()
        if name in {"composer.lock", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "pnpm-lock.yml"}:
            return max(configured, 8 * 1024 * 1024)
        if self._is_auxiliary_scan_file(file_path):
            return max(configured, 2 * 1024 * 1024)
        return configured

    def _apply_file_cap(self, files: list[Path]) -> list[Path]:
        """Apply a deterministic, layout-balanced cap instead of alphabetical truncation."""
        if not self.max_files or len(files) <= self.max_files:
            self._facts.analysis_stats["files_truncated"] = 0
            return files

        buckets: dict[str, list[Path]] = {}
        for file_path in files:
            rel = normalize_rel_path(str(file_path.relative_to(self.project_path))).strip("/")
            parts = [part.lower() for part in rel.split("/") if part]
            if len(parts) >= 2 and parts[0] in {"apps", "packages", "modules", "services", "domains"}:
                bucket = "/".join(parts[:2])
            else:
                bucket = parts[0] if len(parts) > 1 else "<root>"
            buckets.setdefault(bucket, []).append(file_path)

        for bucket_files in buckets.values():
            bucket_files.sort(
                key=lambda path: normalize_rel_path(str(path.relative_to(self.project_path))).lower(),
            )

        selected: list[Path] = []
        bucket_names = sorted(buckets)
        cursor = 0
        while len(selected) < self.max_files and bucket_names:
            remaining: list[str] = []
            for bucket in bucket_names:
                bucket_files = buckets[bucket]
                if cursor < len(bucket_files):
                    selected.append(bucket_files[cursor])
                    if len(selected) >= self.max_files:
                        break
                if cursor + 1 < len(bucket_files):
                    remaining.append(bucket)
            cursor += 1
            bucket_names = remaining

        selected.sort(key=lambda path: normalize_rel_path(str(path.relative_to(self.project_path))).lower())
        self._facts.analysis_stats.update(
            {
                "files_truncated": len(files) - len(selected),
                "file_cap_strategy": "round_robin_by_project_area",
                "file_cap_buckets": len(buckets),
            },
        )
        return selected

    def build(self, progress_callback: callable = None) -> Facts:
        """
        Build Facts from the codebase.

        Args:
            progress_callback: Optional callback(progress: BuildProgress) for updates

        Returns:
            Facts object with extracted data
        """
        build_start = time.perf_counter()
        inventory_start = time.perf_counter()
        self._get_project_inventory()
        test_files = self._collect_test_files()
        self._facts.test_files = test_files
        self._facts.test_files_count = len(test_files)
        self._facts.has_tests = bool(self._facts.has_tests or test_files)
        all_files = self._select_scan_files()
        self._facts.analysis_stats["inventory_ms"] = round(
            (time.perf_counter() - inventory_start) * 1000.0,
            3,
        )

        if self.max_files and len(all_files) > self.max_files:
            logger.info(
                "File cap reached: %s > %s. Sampling across project areas.",
                len(all_files),
                self.max_files,
            )
            uncapped_files = all_files
            all_files = self._apply_file_cap(uncapped_files)
            selected_paths = {
                normalize_rel_path(str(path.relative_to(self.project_path)))
                for path in all_files
            }
            self._capped_out_files = {
                normalize_rel_path(str(path.relative_to(self.project_path)))
                for path in uncapped_files
                if normalize_rel_path(str(path.relative_to(self.project_path))) not in selected_paths
            }
        else:
            self._facts.analysis_stats["files_truncated"] = 0
            self._capped_out_files = set()

        self.progress.total_files = len(all_files)
        logger.info(f"Found {self.progress.total_files} files to analyze")

        import os
        configured_workers = int(os.environ.get("BPD_SCAN_WORKERS", "0") or 0)
        worker_limit = configured_workers if configured_workers > 0 else min(8, os.cpu_count() or 1)
        max_workers = max(1, min(worker_limit, len(all_files) or 1))
        self._facts.analysis_stats["scan_workers"] = max_workers

        def _process_single_file(file_path: Path):
            if self._is_cancelled():
                return

            try:
                # Route to the correct handler.
                if file_path.name.endswith(".blade.php"):
                    self._process_blade_file(file_path)
                elif file_path.suffix.lower() in _PHP_SOURCE_SUFFIXES:
                    self._process_php_file(file_path)
                elif file_path.suffix.lower() in _JS_SOURCE_SUFFIXES:
                    self._process_js_file(file_path)
                elif self._is_auxiliary_scan_file(file_path):
                    self._process_auxiliary_file(file_path)
                else:
                    return

                self._update_progress(file_path, progress_callback)
            except Exception as e:
                logger.error(f"Failed to process {file_path}: {e}")
                with self._lock:
                    self.progress.errors.append(f"{file_path}: {e}")

        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            # Consume the iterator so worker completion and any unexpected
            # wrapper-level exception are observed before sidecar enrichment.
            list(executor.map(_process_single_file, all_files))
        with self._lock:
            self._facts.files.sort(key=str.lower)
        if self._is_cancelled():
            self._facts.analysis_stats.update(
                {
                    "cancelled": True,
                    "files_selected": len(all_files),
                    "files_processed": self.progress.files_processed,
                    "build_ms": round((time.perf_counter() - build_start) * 1000.0, 3),
                },
            )
            return self._facts

        # Laravel migration facts are extracted as a side pass so migrations can stay
        # out of the generic scan surface used by unrelated regex rules.
        self._process_laravel_sidecar_files()
        self._enrich_route_registration_context()

        # Detect duplicates from collected tokens
        self._detect_duplicates()

        # Find enum candidates from string literals
        self._analyze_string_literals()
        self._analyze_project_context()
        self._facts.analysis_stats.update(
            {
                "files_selected": len(all_files),
                "files_processed": self.progress.files_processed,
                "processing_errors": len(self.progress.errors),
                "processing_error_samples": list(self.progress.errors[:20]),
                "parse_errors": int(self._facts.analysis_stats.get("php_ast_error_files", 0) or 0)
                + int(self._facts.analysis_stats.get("php_ast_failures", 0) or 0)
                + int(self._facts.analysis_stats.get("js_ast_error_files", 0) or 0)
                + int(self._facts.analysis_stats.get("js_ast_failures", 0) or 0),
                "build_ms": round((time.perf_counter() - build_start) * 1000.0, 3),
            },
        )

        self._record_fact_statuses()

        logger.info(
            f"Built facts: {len(self._facts.classes)} classes, "
            f"{len(self._facts.methods)} methods, "
            f"{len(self._facts.routes)} routes",
        )

        return self._facts

    def _record_fact_statuses(self) -> None:
        """Initialize domain fact statuses and record parser errors (Q4.5)."""
        route_parse_errors = [e for e in self.progress.errors if "routes" in e.lower()]
        if route_parse_errors:
            self._facts.set_fact_status(
                "routes",
                FactStatus.PARSER_ERROR,
                location="routes",
                details=f"Route parsing encountered errors: {len(route_parse_errors)}",
                parser_error="; ".join(route_parse_errors[:3]),
            )
        elif self._facts.routes:
            self._facts.set_fact_status(
                "routes",
                FactStatus.PRESENT,
                location="routes",
                details=f"{len(self._facts.routes)} routes detected",
            )
        else:
            self._facts.set_fact_status("routes", FactStatus.ABSENT, location="routes")

        if self._facts.controllers:
            self._facts.set_fact_status(
                "controllers",
                FactStatus.PRESENT,
                details=f"{len(self._facts.controllers)} controllers detected",
            )
        else:
            self._facts.set_fact_status("controllers", FactStatus.ABSENT)

        if self._facts.models:
            self._facts.set_fact_status(
                "models",
                FactStatus.PRESENT,
                details=f"{len(self._facts.models)} models detected",
            )
        else:
            self._facts.set_fact_status("models", FactStatus.ABSENT)

        if self._facts.services:
            self._facts.set_fact_status(
                "services",
                FactStatus.PRESENT,
                details=f"{len(self._facts.services)} services detected",
            )
        else:
            self._facts.set_fact_status("services", FactStatus.ABSENT)

        if self._facts.config_usages:
            self._facts.set_fact_status(
                "config_usages",
                FactStatus.PRESENT,
                details=f"{len(self._facts.config_usages)} config usages detected",
            )
        else:
            self._facts.set_fact_status("config_usages", FactStatus.ABSENT)

        if self._facts.migration_table_changes or self._facts.migration_indexes:
            self._facts.set_fact_status("migrations", FactStatus.PRESENT, details="Migrations detected")
        else:
            self._facts.set_fact_status("migrations", FactStatus.ABSENT)

        for err in self.progress.errors:
            if err not in self._facts.parse_errors:
                self._facts.parse_errors.append(err)

    def _find_files(self, pattern: str) -> Generator[Path, None, None]:
        """Find matching inventory files without another filesystem walk."""
        file_pattern = pattern.split("/")[-1]
        for _rel_path, path in inventory_paths(self.project_path, self._get_project_inventory()):
            if not fnmatch.fnmatch(path.name, file_pattern):
                continue
            try:
                if self.max_file_size_kb and path.stat().st_size > (self.max_file_size_kb * 1024):
                    continue
            except OSError:
                continue
            if not self._is_ignored(path):
                yield path

    def _is_ignored(self, path: Path) -> bool:
        """Check if path matches any ignore pattern."""
        import os
        try:
            # Absolute normalization
            p_abs = os.path.abspath(path)
            root_abs = os.path.abspath(self.project_path)

            rel_path = os.path.relpath(p_abs, root_abs)
            rel_path = rel_path.replace("\\", "/")

            if rel_path.startswith(".."):
                return True # Outside project root

            if self._ignore_spec:
                return self._ignore_spec.match_file(rel_path)
        except Exception:
            return True # Safe default

        return False

    def _is_cancelled(self) -> bool:
        """Check if analysis was cancelled."""
        if self.cancellation_check:
            return self.cancellation_check()
        return False

    def _update_progress(self, file_path: Path, callback: callable):
        """Update progress and notify callback (thread-safe)."""
        with self._lock:
            self.progress.files_processed += 1
            self.progress.current_file = str(file_path)
            if callback:
                with contextlib.suppress(Exception):
                    callback(self.progress)

    def _get_file_hash(self, content: str) -> str:
        """Compute hash for file content."""
        return fast_hash_hex(content, 16)

    def _register_source_file(self, rel_path: str, file_hash: str) -> None:
        """Register a scanned source in O(1) while preserving stable list order."""
        with self._lock:
            if rel_path not in self._registered_files:
                self._registered_files.add(rel_path)
                self._facts.files.append(rel_path)
            self._facts.file_hashes[rel_path] = file_hash

    def _increment_analysis_stat(self, key: str, amount: int = 1) -> None:
        with self._lock:
            current = int(self._facts.analysis_stats.get(key, 0) or 0)
            self._facts.analysis_stats[key] = current + int(amount)

    def _append_analysis_sample(self, key: str, sample: dict[str, str], *, limit: int = 20) -> None:
        """Record a bounded, JSON-safe diagnostic sample from concurrent workers."""
        with self._lock:
            current = self._facts.analysis_stats.get(key)
            samples = list(current) if isinstance(current, list) else []
            if len(samples) < limit:
                samples.append({str(name): str(value)[:500] for name, value in sample.items()})
                self._facts.analysis_stats[key] = samples

    def _is_auxiliary_scan_file(self, file_path: Path) -> bool:
        """Files that are scanned for regex/security rules but not parsed structurally."""
        low = str(file_path.name or "").lower()
        if low in _AUXILIARY_TEXT_NAMES or low.startswith(".env."):
            return True
        return file_path.suffix.lower() in _AUXILIARY_TEXT_SUFFIXES

    def _process_auxiliary_file(self, file_path: Path) -> None:
        """Register config and lock files for regex-based rules."""
        try:
            content = read_text_cached(
                file_path,
                max_size_bytes=self._max_scan_bytes(file_path),
            )
            file_hash = self._get_file_hash(content)
            rel_path = normalize_rel_path(str(file_path.relative_to(self.project_path)))
            self._register_source_file(rel_path, file_hash)
        except Exception as e:
            logger.warning(f"Error processing auxiliary file {file_path}: {e}")
            with self._lock:
                self.progress.errors.append(f"{file_path}: {e}")


    def _init_treesitter(self):
        """Initialize Tree-sitter parsers if available (thread-local)."""
        if hasattr(self._local, "php_parser"):
            return

        try:
            import tree_sitter
            import tree_sitter_php

            # Load PHP language
            self._local.php_lang = tree_sitter.Language(tree_sitter_php.language_php())
            self._local.php_parser = tree_sitter.Parser(self._local.php_lang)
            logger.info(f"Tree-sitter PHP parser initialized in thread {threading.get_ident()}")
        except ImportError:
            logger.warning("Tree-sitter not installed. Using regex fallback.")
            self._local.php_parser = None
        except Exception as e:
            logger.warning(f"Failed to initialize Tree-sitter: {e}")
            self._local.php_parser = None

    def _get_query(self, lang, query_str: str):
        """Get a cached Tree-sitter query (thread-local)."""
        if not hasattr(self._local, "query_cache"):
            self._local.query_cache = {}

        cache_key = (id(lang), query_str)
        if cache_key not in self._local.query_cache:
            import tree_sitter
            self._local.query_cache[cache_key] = tree_sitter.Query(lang, query_str)

        return self._local.query_cache[cache_key]

    def _get_treesitter_js(self, ext: str) -> tuple[object | None, object | None]:
        """Get a Tree-sitter parser/language for a JS/TS extension (thread-local)."""
        ext = (ext or "").lower().lstrip(".")
        grammar_ext = {"mjs": "js", "cjs": "js", "mts": "ts", "cts": "ts"}.get(ext, ext)
        if grammar_ext not in {"js", "jsx", "ts", "tsx"}:
            return (None, None)

        if not hasattr(self._local, "js_parsers"):
            self._local.js_parsers = {}
            self._local.js_langs = {}

        if ext in self._local.js_parsers and ext in self._local.js_langs:
            return (self._local.js_parsers[ext], self._local.js_langs[ext])

        try:
            import tree_sitter
        except Exception:
            return (None, None)

        try:
            if grammar_ext in {"js", "jsx"}:
                import tree_sitter_javascript
                lang = tree_sitter.Language(tree_sitter_javascript.language())
                parser = tree_sitter.Parser(lang)
            else:
                import tree_sitter_typescript
                lang_ptr = (
                    tree_sitter_typescript.language_tsx()
                    if grammar_ext == "tsx"
                    else tree_sitter_typescript.language_typescript()
                )
                lang = tree_sitter.Language(lang_ptr)
                parser = tree_sitter.Parser(lang)

            self._local.js_langs[ext] = lang
            self._local.js_parsers[ext] = parser
            return (parser, lang)
        except Exception:
            return (None, None)

    # ----------------------------------------------------------------------
    # Language Collector Forwarders (Delegated to specialized collectors)
    # ----------------------------------------------------------------------

    def _process_php_file(self, file_path):
        """Process a PHP file and extract facts."""
        self.php_collector.process_file(file_path)

    @staticmethod
    def _looks_like_route_source(file_path: str, content: str) -> bool:
        return SidecarCollector.looks_like_route_source(file_path, content)

    def _enrich_route_registration_context(self) -> None:
        self.sidecar_collector.enrich_route_registration_context()

    def _parse_php_treesitter(
        self,
        file_path: str,
        content: str,
        file_hash: str,
        rel_path: str,
        is_ts: bool = False,
    ) -> bool:
        return self.php_collector.parse_php_treesitter(file_path, content, file_hash, rel_path, is_ts=is_ts)

    def _extract_calls_from_node(
        self,
        body_node,
        content: str,
    ):
        return self.php_collector.extract_calls_from_node(body_node, content)

    def _extract_ts_function(
        self,
        fn_node,
        namespace: str,
        file_path: str,
        file_hash: str,
        content: str,
    ) -> None:
        self.php_collector.extract_ts_function(fn_node, namespace, file_path, file_hash, content)

    def _extract_ts_script(
        self,
        root_node,
        namespace: str,
        file_path: str,
        file_hash: str,
        content: str,
    ) -> None:
        self.php_collector.extract_ts_script(root_node, namespace, file_path, file_hash, content)

    def _extract_ts_method(self, method_node, class_info, content):
        self.php_collector.extract_ts_method(method_node, class_info, content)

    def _get_caps_dict(self, captures):
        return self.php_collector.get_caps_dict(captures)

    def _parse_php_basic(
        self,
        file_path: str,
        content: str,
        file_hash: str,
        rel_path: str,
    ):
        self.php_collector.parse_php_basic(file_path, content, file_hash, rel_path)

    def _register_class_info(self, class_info, *, dedupe_existing: bool = False) -> None:
        self.php_collector.register_class_info(class_info, dedupe_existing=dedupe_existing)

    def _class_fact_buckets(self, class_info):
        return self.php_collector.class_fact_buckets(class_info)

    def _process_laravel_sidecar_files(self) -> None:
        self.sidecar_collector.process_sidecars()

    @staticmethod
    def _looks_like_migration_source(content: str) -> bool:
        return SidecarCollector.looks_like_migration_source(content)

    @staticmethod
    def _is_conventional_migration_sidecar(file_path: str) -> bool:
        return SidecarCollector.is_conventional_migration_sidecar(file_path)

    def _extract_migration_facts(self, file_path: str, content: str) -> None:
        self.sidecar_collector.extract_migration_facts(file_path, content)

    def _migration_up_scope(self, content: str):
        return self.sidecar_collector.migration_up_scope(content)

    def _extract_migration_body_facts(
        self,
        file_path: str,
        migration_content: str,
        offset: int,
    ) -> None:
        self.sidecar_collector.extract_migration_body_facts(file_path, migration_content, offset)

    def _extract_model_attribute_configs(self, file_path: str, content: str) -> None:
        self.sidecar_collector.extract_model_attribute_configs(file_path, content)

    def _extract_broadcast_channels(self, file_path: str, content: str) -> None:
        self.sidecar_collector.extract_broadcast_channels(file_path, content)

    def _build_broadcast_channel_fact(
        self,
        file_path: str,
        line_number: int,
        pattern: str,
        args_text: str,
        chain_text: str,
    ):
        return self.sidecar_collector.build_broadcast_channel_fact(file_path, line_number, pattern, args_text, chain_text)

    def _parse_php_string_arguments(self, text: str):
        return self.sidecar_collector.parse_php_string_arguments(text)

    def _parse_php_assoc_mapping(self, text: str):
        return self.sidecar_collector.parse_php_assoc_mapping(text)

    def _parse_php_column_argument(self, text: str):
        return self.sidecar_collector.parse_php_column_argument(text)

    def _referenced_table_for_column(self, column_name: str, chain: str):
        return self.sidecar_collector.referenced_table_for_column(column_name, chain)

    def _parse_referenced_columns(self, chain: str):
        return self.sidecar_collector.parse_referenced_columns(chain)

    def _to_snake_case(self, name: str) -> str:
        return self.sidecar_collector.to_snake_case(name)

    def _pluralize_table_name(self, name: str) -> str:
        return self.sidecar_collector.pluralize_table_name(name)

    def _has_existing_class_fact(self, file_path: str, fqcn: str, bucket: str = "classes") -> bool:
        return self.php_collector.has_existing_class_fact(file_path, fqcn, bucket=bucket)

    def _has_existing_method_fact(self, file_path: str, method_fqn: str) -> bool:
        return self.php_collector.has_existing_method_fact(file_path, method_fqn)

    def _php_class_scope_depth(self, content: str, class_open_brace: int, position: int) -> int:
        return self.php_collector.php_class_scope_depth(content, class_open_brace, position)

    def _extract_validation(self, file_path: str, method_name: str, body: str, line_num: int):
        self.php_collector.extract_validation(file_path, method_name, body, line_num)

    def _extract_validations_ts(
        self,
        file_path: str,
        method_name: str,
        method_body_node,
        content: str,
        method_start_line: int,
    ) -> None:
        self.php_collector.extract_validations_ts(file_path, method_name, method_body_node, content, method_start_line)

    def _extract_queries(self, file_path: str, method_name: str, body: str, line_num: int):
        self.php_collector.extract_queries(file_path, method_name, body, line_num)

    def _extract_queries_ts(
        self,
        file_path: str,
        method_name: str,
        method_body_node,
        content: str,
        method_start_line: int,
    ) -> None:
        self.php_collector.extract_queries_ts(file_path, method_name, method_body_node, content, method_start_line)

    def _extract_relation_accesses_ts(
        self,
        file_path: str,
        method_name: str,
        method_body_node,
        content: str,
        method_start_line: int,
    ) -> None:
        self.php_collector.extract_relation_accesses_ts(file_path, method_name, method_body_node, content, method_start_line)

    def _extract_assoc_arrays_ts(
        self,
        file_path: str,
        method_name: str,
        method_body_node,
        content: str,
        method_start_line: int,
    ) -> None:
        self.php_collector.extract_assoc_arrays_ts(file_path, method_name, method_body_node, content, method_start_line)

    def _extract_config_usages_ts(
        self,
        file_path: str,
        method_name: str,
        method_body_node,
        content: str,
        method_start_line: int,
    ) -> None:
        self.php_collector.extract_config_usages_ts(file_path, method_name, method_body_node, content, method_start_line)

    def _collect_duplicate_candidate_ts(
        self,
        file_path: str,
        start_line: int,
        end_line: int,
        body_node,
        content: str,
    ) -> None:
        self.php_collector.collect_duplicate_candidate_ts(file_path, start_line, end_line, body_node, content)

    def _extract_routes(self, file_path: str, content: str):
        self.sidecar_collector.extract_routes(file_path, content)

    def _route_chain_fragment(self, text: str, route_call_start: int) -> str:
        return self.sidecar_collector.route_chain_fragment(text, route_call_start)

    def _route_call_fragment(self, text: str, start: int) -> str:
        return self.sidecar_collector.route_call_fragment(text, start)

    def _iter_route_statements(self, content: str):
        return self.sidecar_collector.iter_route_statements(content)

    def _extract_route_group_contexts(self, statements):
        return self.sidecar_collector.extract_route_group_contexts(statements)

    def _route_context_for_offset(self, groups, offset: int):
        return self.sidecar_collector.route_context_for_offset(groups, offset)

    def _extract_route_middleware(self, text: str):
        return self.sidecar_collector.extract_route_middleware(text)

    def _extract_route_prefixes(self, text: str):
        return self.sidecar_collector.extract_route_prefixes(text)

    def _extract_route_name(self, text: str):
        return self.sidecar_collector.extract_route_name(text)

    def _extract_route_handler(self, text: str):
        return self.sidecar_collector.extract_route_handler(text)

    @staticmethod
    def _merge_route_tokens(base, incoming):
        return SidecarCollector.merge_route_tokens(base, incoming)

    @staticmethod
    def _join_route_prefix_and_uri(prefixes, uri: str) -> str:
        return SidecarCollector.join_route_prefix_and_uri(prefixes, uri)

    @staticmethod
    def _find_matching_brace(text: str, open_idx: int) -> int:
        return SidecarCollector.find_matching_brace(text, open_idx)

    def _collect_string_literals(self, file_path: str, content: str, lines):
        self.php_collector.collect_string_literals(file_path, content, lines)

    def _collect_duplicate_candidate(
        self,
        file_path: str,
        start_line: int,
        end_line: int,
        code: str,
    ) -> None:
        self.php_collector.collect_duplicate_candidate(file_path, start_line, end_line, code)

    def _process_js_file(self, file_path):
        """Process JavaScript/TypeScript files."""
        self.js_collector.process_file(file_path)

    def _parse_react_treesitter(
        self,
        file_path: str,
        content: str,
        file_hash: str,
    ) -> bool:
        return self.js_collector.parse_react_treesitter(file_path, content, file_hash)

    def _parse_react_basic(self, file_path: str, content: str, file_hash: str):
        self.js_collector.parse_react_basic(file_path, content, file_hash)

    def _collect_frontend_symbol_graph(self, file_path: str, content: str) -> None:
        self.js_collector.collect_frontend_symbol_graph(file_path, content)

    def _process_blade_file(self, file_path):
        """Process Blade template file."""
        self.blade_collector.process_file(file_path)

    def _detect_blade_queries(self, file_path: str, content: str):
        self.blade_collector.detect_blade_queries(file_path, content)

    def _detect_blade_raw_echoes(self, file_path: str, content: str) -> None:
        self.blade_collector.detect_blade_raw_echoes(file_path, content)


    def _detect_duplicates(self):
        """Analyze collected token windows and merge into duplicated segments.

        We use overlapping token windows (chunks) and then merge consecutive matches between the
        same two method bodies into a longer duplicated segment. This avoids emitting one finding
        per window (noise) and enables stable per-file duplication percentage.
        """
        chunk_size = int(getattr(self, "_dup_chunk_size", 50))
        step = int(getattr(self, "_dup_step", 25))
        if chunk_size <= 0 or step <= 0:
            self._facts._duplication = {}
            return

        # Collect window matches between method pairs.
        # match tuple: (idx_a, idx_b, occ_a, occ_b, chunk_hash)
        pair_matches: dict[tuple[str, str], list[tuple[int, int, tuple, tuple, str]]] = {}

        for hash_val, occs in self._token_hashes.items():
            if len(occs) < 2:
                continue

            # Cap per-hash occurrences to prevent pathological blowups.
            occs = list(occs)
            if len(occs) > 16:
                occs = occs[:16]

            pairs_emitted = 0
            max_pairs_per_hash = 80

            for i in range(len(occs)):
                for j in range(i + 1, len(occs)):
                    if pairs_emitted >= max_pairs_per_hash:
                        break

                    a = occs[i]
                    b = occs[j]
                    # occurrence tuple: (file, ln0, ln1, snippet, token_count, method_key, start_token_idx)
                    ma = a[5]
                    mb = b[5]
                    if not ma or not mb or ma == mb:
                        continue

                    if ma < mb:
                        key = (ma, mb)
                        pair_matches.setdefault(key, []).append((a[6], b[6], a, b, hash_val))
                    else:
                        key = (mb, ma)
                        pair_matches.setdefault(key, []).append((b[6], a[6], b, a, hash_val))

                    pairs_emitted += 1

        candidate_duplicates: list[DuplicateBlock] = []
        method_intervals: dict[str, list[tuple[int, int]]] = {}

        def _merge_intervals(xs: list[tuple[int, int]]) -> list[tuple[int, int]]:
            if not xs:
                return []
            xs = sorted(xs, key=lambda t: (t[0], t[1]))
            merged: list[tuple[int, int]] = []
            cur_s, cur_e = xs[0]
            for s, e in xs[1:]:
                if s <= cur_e:
                    cur_e = max(cur_e, e)
                else:
                    merged.append((cur_s, cur_e))
                    cur_s, cur_e = s, e
            merged.append((cur_s, cur_e))
            return merged

        # Merge consecutive window matches into segments (require at least 2 windows -> >= 75 tokens with defaults).
        for (ma, mb), matches in pair_matches.items():
            seen: set[tuple[int, int, str]] = set()
            uniq: list[tuple[int, int, tuple, tuple, str]] = []
            for m in matches:
                k = (int(m[0]), int(m[1]), str(m[4]))
                if k in seen:
                    continue
                seen.add(k)
                uniq.append(m)

            uniq.sort(key=lambda t: (t[0], t[1], t[4]))
            if not uniq:
                continue

            seq: list[tuple[int, int, tuple, tuple, str]] = []
            for m in uniq:
                if not seq:
                    seq = [m]
                    continue
                prev = seq[-1]
                if int(m[0]) == int(prev[0]) + step and int(m[1]) == int(prev[1]) + step:
                    seq.append(m)
                    continue

                # finalize previous seq
                if len(seq) >= 2:
                    span_tokens = chunk_size + (len(seq) - 1) * step
                    a0 = seq[0][2]
                    b0 = seq[0][3]
                    aN = seq[-1][2]
                    bN = seq[-1][3]

                    seg_hash = fast_hash_hex("|".join([x[4] for x in seq]), 16)

                    candidate_duplicates.append(
                        DuplicateBlock(
                            hash=seg_hash,
                            token_count=span_tokens,
                            occurrences=[
                                (a0[0], int(a0[1]), int(aN[2])),
                                (b0[0], int(b0[1]), int(bN[2])),
                            ],
                            code_snippet=(str(a0[3])[:200] if a0[3] else ""),
                        ),
                    )

                    # Mark duplicated token spans for per-file duplication percentage.
                    a_start = int(seq[0][0])
                    b_start = int(seq[0][1])
                    a_len = int(self._dup_method_token_counts.get(ma, 0) or 0)
                    b_len = int(self._dup_method_token_counts.get(mb, 0) or 0)
                    if a_len > 0:
                        method_intervals.setdefault(ma, []).append((a_start, min(a_len, a_start + span_tokens)))
                    if b_len > 0:
                        method_intervals.setdefault(mb, []).append((b_start, min(b_len, b_start + span_tokens)))

                seq = [m]

            # finalize last seq
            if len(seq) >= 2:
                span_tokens = chunk_size + (len(seq) - 1) * step
                a0 = seq[0][2]
                b0 = seq[0][3]
                aN = seq[-1][2]
                bN = seq[-1][3]

                seg_hash = fast_hash_hex("|".join([x[4] for x in seq]), 16)
                candidate_duplicates.append(
                    DuplicateBlock(
                        hash=seg_hash,
                        token_count=span_tokens,
                        occurrences=[
                            (a0[0], int(a0[1]), int(aN[2])),
                            (b0[0], int(b0[1]), int(bN[2])),
                        ],
                        code_snippet=(str(a0[3])[:200] if a0[3] else ""),
                    ),
                )

                a_start = int(seq[0][0])
                b_start = int(seq[0][1])
                a_len = int(self._dup_method_token_counts.get(ma, 0) or 0)
                b_len = int(self._dup_method_token_counts.get(mb, 0) or 0)
                if a_len > 0:
                    method_intervals.setdefault(ma, []).append((a_start, min(a_len, a_start + span_tokens)))
                if b_len > 0:
                    method_intervals.setdefault(mb, []).append((b_start, min(b_len, b_start + span_tokens)))

        def _normalize_duplicate_blocks(blocks: list[DuplicateBlock]) -> list[DuplicateBlock]:
            """
            Collapse pairwise duplicate segments into unique duplicate blocks.

            Window matching can produce repeated hashes across many method-pairs
            and overlapping ranges in the same file. We normalize by hash and
            merge overlapping line ranges per file to keep one stable block.
            """
            grouped: dict[str, list[DuplicateBlock]] = {}
            for block in blocks:
                grouped.setdefault(str(block.hash), []).append(block)

            normalized: list[DuplicateBlock] = []
            for hash_val, members in grouped.items():
                token_count = max(int(getattr(m, "token_count", 0) or 0) for m in members)
                snippet = ""
                by_file: dict[str, list[tuple[int, int]]] = {}

                for member in members:
                    cur_snippet = str(getattr(member, "code_snippet", "") or "")
                    if len(cur_snippet) > len(snippet):
                        snippet = cur_snippet

                    for occ in (getattr(member, "occurrences", None) or []):
                        if len(occ) != 3:
                            continue
                        fp = str(occ[0] or "")
                        if not fp:
                            continue
                        s = int(occ[1])
                        e = int(occ[2])
                        if s > e:
                            s, e = e, s
                        by_file.setdefault(fp, []).append((s, e))

                merged_occurrences: list[tuple[str, int, int]] = []
                for fp, intervals in by_file.items():
                    for s, e in _merge_intervals(intervals):
                        merged_occurrences.append((fp, int(s), int(e)))

                if len(merged_occurrences) < 2:
                    continue

                merged_occurrences.sort(key=lambda o: (o[0], int(o[1]), int(o[2])))
                normalized.append(
                    DuplicateBlock(
                        hash=hash_val,
                        token_count=token_count,
                        occurrences=merged_occurrences,
                        code_snippet=snippet[:200],
                    ),
                )

            return normalized

        # Keep a bounded set of duplicate segments to avoid noise in the report.
        candidate_duplicates = _normalize_duplicate_blocks(candidate_duplicates)
        candidate_duplicates.sort(key=lambda d: (-int(d.token_count or 0), -len(d.occurrences or []), d.hash))
        max_dups = 200
        self._facts.duplicates.extend(candidate_duplicates[:max_dups])

        # Per-file duplication percentage (derived; stored as a private attr on Facts).
        total_tokens_by_file: dict[str, int] = {}
        dup_tokens_by_file: dict[str, int] = {}

        for mkey, total in self._dup_method_token_counts.items():
            fp = self._dup_method_file.get(mkey, "")
            if not fp:
                continue
            total_tokens_by_file[fp] = total_tokens_by_file.get(fp, 0) + int(total or 0)

            intervals = _merge_intervals(method_intervals.get(mkey, []))
            dup_len = sum(max(0, e - s) for s, e in intervals)
            dup_tokens_by_file[fp] = dup_tokens_by_file.get(fp, 0) + dup_len

        duplication: dict[str, dict] = {}
        for fp, total in total_tokens_by_file.items():
            if total <= 0:
                continue
            dup = int(dup_tokens_by_file.get(fp, 0) or 0)
            pct = (dup / total) * 100.0
            duplication[fp] = {
                "duplicated_tokens": dup,
                "total_tokens": int(total),
                "duplication_pct": float(pct),
                "duplicate_blocks": len([d for d in self._facts.duplicates if any(o[0] == fp for o in d.occurrences)]),
            }

        self._facts._duplication = duplication

    def _analyze_string_literals(self):
        """Mark string literals that are enum candidates."""
        # Known enum value patterns
        enum_patterns = {
            "status": [
                "pending", "approved", "rejected", "cancelled", "completed", "active", "inactive",
                # Common SaaS workflow states.
                "open", "closed", "planned", "scheduled", "confirmed", "rescheduled", "no_show",
                # Common billing/payment states.
                "paid", "unpaid", "partially_paid", "received",
            ],
            "role": ["admin", "user", "guest", "moderator", "editor"],
            "type": ["primary", "secondary", "default", "danger", "warning", "success"],
            "state": ["draft", "published", "archived", "deleted"],
            "priority": ["low", "medium", "high", "urgent", "critical"],
            "channel": ["email", "sms", "whatsapp", "push", "in_app"],

            # Game-specific patterns
            "game_status": ["waiting", "in_progress", "finished", "paused", "cancelled", "staging"],
            "game_phase": ["day", "night", "discussion", "voting", "action", "setup", "reveal"],
            "player_status": ["alive", "dead", "spectator", "disconnected", "eliminated"],
            "werewolf_role": ["villager", "wolf", "doc", "seer", "witch", "hunter", "cupid", "amor", "bodyguard", "lycan"],
            "action_type": ["vote", "kill", "save", "poison", "check", "protect", "link"],
        }

        for literal in self._facts.string_literals:
            value_lower = literal.value.lower()

            # Check if it matches known patterns
            for enum_name, values in enum_patterns.items():
                if value_lower in values:
                    literal.is_enum_candidate = True
                    literal.suggested_enum_name = f"{enum_name.title()}Enum"
                    break
            # Important: do NOT mark literals as enum candidates solely due to frequency.
            # That creates a lot of noise for config keys, cache drivers, etc. We only mark
            # known domain-like values here; rules can still group/score by patterns.

    def _analyze_project_context(self) -> None:
        """Derive coarse project context signals for noise-aware rules."""
        context = getattr(self._facts, "project_context", None)
        if context is None:
            return

        tenant_mode, tenant_signals = self._detect_tenant_context()
        backend_context = self._detect_backend_structure_context()
        business_context = self._detect_project_business_context(backend_context)
        detected_capabilities = self._detect_backend_capabilities(
            tenant_mode=tenant_mode,
            tenant_signals=tenant_signals,
            backend_context=backend_context,
            business_context=business_context,
        )
        detected_expectations = self._detect_team_expectations(
            backend_context=backend_context,
            detected_capabilities=detected_capabilities,
        )

        explicit_profile = self._normalize_context_key(
            self._context_overrides.get("architecture_profile")
            or self._context_overrides.get("backend_architecture_profile")
            or self._context_overrides.get("architecture_style"),
        )
        explicit_project_type = self._normalize_context_key(
            self._context_overrides.get("project_type")
            or self._context_overrides.get("project_business_context")
            or self._context_overrides.get("business_context"),
        )
        explicit_capabilities = self._normalize_bool_map(
            self._context_overrides.get("capabilities")
            or self._context_overrides.get("technical_capabilities")
            or {},
        )
        explicit_expectations = self._normalize_bool_map(
            self._context_overrides.get("team_expectations")
            or self._context_overrides.get("team_standards")
            or {},
        )

        matrix = None
        resolved_context = None
        try:
            from core.context_profiles import ContextProfileMatrix

            matrix = self._context_matrix or ContextProfileMatrix.load_default()
            detected_project_type = str(business_context.get("project_type", "unknown"))
            detected_project_type_confidence = float(business_context.get("confidence", 0.0) or 0.0)
            detected_project_type_confidence_kind = str(business_context.get("confidence_kind", "unknown") or "unknown")
            detected_profile = str(backend_context.get("profile", "unknown"))
            detected_profile_confidence = float(backend_context.get("confidence", 0.0) or 0.0)
            detected_profile_confidence_kind = str(backend_context.get("confidence_kind", "unknown") or "unknown")
            matrix_detected_capabilities = detected_capabilities
            matrix_detected_expectations = detected_expectations
            if str(getattr(matrix, "framework", "") or "").strip().lower() == "react":
                react_context = self._detect_react_matrix_context()
                detected_project_type = str(react_context.get("project_type", "standalone") or "standalone")
                detected_project_type_confidence = float(react_context.get("project_type_confidence", 0.0) or 0.0)
                detected_project_type_confidence_kind = str(
                    react_context.get("project_type_confidence_kind", "heuristic") or "heuristic",
                )
                detected_profile = str(react_context.get("profile", "component-driven") or "component-driven")
                detected_profile_confidence = float(react_context.get("profile_confidence", 0.0) or 0.0)
                detected_profile_confidence_kind = str(
                    react_context.get("profile_confidence_kind", "heuristic") or "heuristic",
                )
                matrix_detected_capabilities = dict(react_context.get("capabilities", {}) or {})
                matrix_detected_expectations = {}
            resolved_context = matrix.resolve_context(
                explicit_project_type=explicit_project_type,
                detected_project_type=detected_project_type,
                detected_project_type_confidence=detected_project_type_confidence,
                detected_project_type_confidence_kind=detected_project_type_confidence_kind,
                explicit_profile=explicit_profile,
                detected_profile=detected_profile,
                detected_profile_confidence=detected_profile_confidence,
                detected_profile_confidence_kind=detected_profile_confidence_kind,
                explicit_capabilities=explicit_capabilities,
                detected_capabilities=matrix_detected_capabilities,
                explicit_expectations=explicit_expectations,
                detected_expectations=matrix_detected_expectations,
            )
        except Exception:
            resolved_context = None

        context.tenant_mode = tenant_mode
        context.tenant_signals = tenant_signals[:12]

        context.backend_framework = str(getattr(matrix, "framework", None) or backend_context.get("framework", "unknown"))
        auto_detected_capabilities_payload: dict[str, dict[str, object]] = {
            key: {
                "enabled": bool(enabled),
                "confidence": float(confidence or 0.0),
                "source": "detected",
                "evidence": list(evidence or [])[:8],
            }
            for key, (enabled, confidence, evidence) in (detected_capabilities or {}).items()
        }
        auto_detected_expectations_payload: dict[str, dict[str, object]] = {
            key: {
                "enabled": bool(enabled),
                "confidence": float(confidence or 0.0),
                "source": "detected",
                "evidence": list(evidence or [])[:8],
            }
            for key, (enabled, confidence, evidence) in (detected_expectations or {}).items()
        }
        if resolved_context is not None:
            context.project_business_context = str(resolved_context.project_type or "unknown")
            context.project_business_confidence = float(resolved_context.project_type_confidence or 0.0)
            context.project_business_confidence_kind = str(resolved_context.project_type_confidence_kind or "unknown")
            context.project_business_source = str(resolved_context.project_type_source or "default")

            context.backend_architecture_profile = str(resolved_context.architecture_profile or "unknown")
            context.backend_profile_confidence = float(resolved_context.architecture_profile_confidence or 0.0)
            context.backend_profile_confidence_kind = str(
                getattr(resolved_context, "architecture_profile_confidence_kind", "unknown") or "unknown",
            )
            context.backend_profile_source = str(resolved_context.architecture_profile_source or "default")

            capabilities_payload: dict[str, dict[str, object]] = {}
            for key, state in (resolved_context.capabilities or {}).items():
                capabilities_payload[key] = {
                    "enabled": bool(getattr(state, "enabled", False)),
                    "confidence": float(getattr(state, "confidence", 0.0) or 0.0),
                    "source": str(getattr(state, "source", "default") or "default"),
                    "evidence": list(getattr(state, "evidence", []) or [])[:8],
                }
            context.backend_capabilities = capabilities_payload

            expectations_payload: dict[str, dict[str, object]] = {}
            for key, state in (resolved_context.team_expectations or {}).items():
                expectations_payload[key] = {
                    "enabled": bool(getattr(state, "enabled", False)),
                    "confidence": float(getattr(state, "confidence", 0.0) or 0.0),
                    "source": str(getattr(state, "source", "default") or "default"),
                    "evidence": list(getattr(state, "evidence", []) or [])[:8],
                }
            context.backend_team_expectations = expectations_payload
        else:
            context.project_business_context = str(business_context.get("project_type", "unknown") or "unknown")
            context.project_business_confidence = float(business_context.get("confidence", 0.0) or 0.0)
            context.project_business_confidence_kind = str(business_context.get("confidence_kind", "unknown") or "unknown")
            context.project_business_source = "detected"

            context.backend_architecture_profile = str(backend_context.get("profile", "unknown"))
            context.backend_profile_confidence = float(backend_context.get("confidence", 0.0) or 0.0)
            context.backend_profile_confidence_kind = str(backend_context.get("confidence_kind", "unknown") or "unknown")
            context.backend_profile_source = "detected"
            context.backend_capabilities = auto_detected_capabilities_payload
            context.backend_team_expectations = auto_detected_expectations_payload

        context.project_business_signals = list(business_context.get("signals", []) or [])[:16]
        context.backend_profile_signals = list(backend_context.get("signals", []) or [])[:16]
        context.backend_profile_debug = dict(backend_context.get("debug", {}) or {})
        context.backend_structure_mode = str(backend_context.get("broad_mode", "unknown") or "unknown")
        context.backend_layers = list(backend_context.get("layers", []) or [])[:12]

        # Canonical context schema aliases.
        context.project_type = str(context.project_business_context or "unknown")
        context.architecture_style = str(context.backend_architecture_profile or "unknown")
        context.capabilities = dict(context.backend_capabilities or {})
        context.team_expectations = dict(context.backend_team_expectations or {})
        context.auto_detected_context = {
            "project_type": str(business_context.get("project_type", "unknown") or "unknown"),
            "project_type_confidence": float(business_context.get("confidence", 0.0) or 0.0),
            "project_type_confidence_kind": str(business_context.get("confidence_kind", "unknown") or "unknown"),
            "architecture_style": str(backend_context.get("profile", "unknown") or "unknown"),
            "architecture_confidence": float(backend_context.get("confidence", 0.0) or 0.0),
            "architecture_confidence_kind": str(backend_context.get("confidence_kind", "unknown") or "unknown"),
            "capabilities": auto_detected_capabilities_payload,
            "team_expectations": auto_detected_expectations_payload,
            "evidence": {
                "project_business_signals": list(business_context.get("signals", []) or [])[:16],
                "architecture_signals": list(backend_context.get("signals", []) or [])[:16],
            },
        }

        if matrix is not None:
            context.context_matrix_version = int(getattr(matrix, "schema_version", 0) or 0)
        context.context_resolution_signals = self._context_resolution_signals(context)

        # Keep tenant_mode aligned with resolved capability when explicitly provided.
        multi_tenant_state = (context.backend_capabilities or {}).get("multi_tenant", {})
        if isinstance(multi_tenant_state, dict):
            mt_enabled = bool(multi_tenant_state.get("enabled", False))
            mt_source = str(multi_tenant_state.get("source", "default") or "default")
            if mt_source == "explicit":
                context.tenant_mode = "tenant" if mt_enabled else "non_tenant"

        react_mode, shared_roots = self._detect_react_structure_context()
        context.react_structure_mode = react_mode
        context.react_shared_roots = shared_roots[:12]

        has_i18n, i18n_helpers = self._detect_i18n_context()
        context.has_i18n = has_i18n
        context.i18n_helpers = i18n_helpers[:12]

        context.custom_head_wrappers = self._detect_custom_head_wrappers()[:12]
        context.auth_flow_paths = self._detect_auth_flow_paths()[:20]
        context.shared_infra_roots = self._detect_shared_infra_roots()[:20]

    def _detect_tenant_context(self) -> tuple[str, list[str]]:
        strong_markers = (
            "tenant",
            "tenant_id",
            "clinic",
            "clinic_id",
            "workspace",
            "workspace_id",
            "organization",
            "organization_id",
            "tenant_access",
            "clinic_access",
        )
        weak_markers = ("account", "account_id", "practice", "branch")

        strong_hits = 0
        signals: list[str] = []

        for rel_path in getattr(self._facts, "files", []) or []:
            low = str(rel_path or "").lower().replace("\\", "/")
            for marker in strong_markers:
                if marker in low:
                    strong_hits += 1
                    signals.append(f"file:{rel_path}#{marker}")
                    break

        for route in getattr(self._facts, "routes", []) or []:
            route_text = " ".join(
                [
                    str(getattr(route, "uri", "") or ""),
                    str(getattr(route, "controller", "") or ""),
                    " ".join(str(item or "") for item in (getattr(route, "middleware", []) or [])),
                ],
            ).lower()
            for marker in strong_markers:
                if marker in route_text:
                    strong_hits += 1
                    signals.append(f"route:{getattr(route, 'uri', '')}#{marker}")
                    break

        weak_only = False
        if strong_hits == 0:
            for rel_path in getattr(self._facts, "files", []) or []:
                low = str(rel_path or "").lower().replace("\\", "/")
                if any(marker in low for marker in weak_markers):
                    weak_only = True
                    signals.append(f"weak-file:{rel_path}")
                    break
            if not weak_only:
                for route in getattr(self._facts, "routes", []) or []:
                    route_text = " ".join(
                        [
                            str(getattr(route, "uri", "") or ""),
                            str(getattr(route, "controller", "") or ""),
                            str(getattr(route, "action", "") or ""),
                        ],
                    ).lower()
                    if any(marker in route_text for marker in weak_markers):
                        weak_only = True
                        signals.append(f"weak-route:{getattr(route, 'uri', '')}")
                        break

        if strong_hits >= 3 or (strong_hits >= 2 and any("route:" in signal for signal in signals)):
            return ("tenant", signals)
        if strong_hits == 0:
            return ("non_tenant", signals)
        return ("unknown", signals)

    def _detect_backend_structure_context(self) -> dict[str, object]:
        project_type = getattr(getattr(self.project_info, "project_type", None), "value", None) or str(
            getattr(self.project_info, "project_type", "") or "",
        )
        framework = "laravel" if str(project_type).startswith("laravel") or "laravel/framework" in getattr(self.project_info, "packages", {}) else ("php" if any(str(path or "").lower().endswith(".php") for path in getattr(self._facts, "files", []) or []) else "unknown")

        layer_markers = {
            "actions": ("/actions/",),
            "services": ("/services/",),
            "repositories": ("/repositories/", "/repository/"),
            "dto": ("/dto/", "/dtos/"),
            "providers": ("/providers/",),
            "contracts": ("/contracts/",),
            "enums": ("/enums/",),
            "resources": ("/http/resources/",),
            "requests": ("/http/requests/", "/requests/"),
        }
        modular_root_markers = ("/domains/", "/domain/", "/modules/", "/module/")

        detected_layers: set[str] = set()
        modular_root_hits = 0
        api_controller_hits = 0
        api_resource_hits = 0
        controller_hits = 0
        model_hits = 0
        signals: list[str] = []

        for rel_path in getattr(self._facts, "files", []) or []:
            low = str(rel_path or "").lower().replace("\\", "/")
            if not low.endswith(".php"):
                continue

            if any(marker in low for marker in modular_root_markers):
                modular_root_hits += 1
                signals.append(f"modular:{rel_path}")

            for layer, markers in layer_markers.items():
                if any(marker in low for marker in markers):
                    detected_layers.add(layer)
                    break

            if "/http/controllers/" in low:
                controller_hits += 1
            if "/models/" in low:
                model_hits += 1
            if "/http/controllers/api/" in low or "/api/" in low:
                api_controller_hits += 1
            if "/http/resources/" in low or low.endswith("resource.php"):
                api_resource_hits += 1

        # Promote semantic class facts into the architecture profile. Paths
        # remain useful evidence, but renamed or domain-colocated classes must
        # not disappear from the architecture merely because they do not live
        # in Laravel's default folders.
        semantic_layers = {
            "services": getattr(self._facts, "services", []),
            "repositories": getattr(self._facts, "repositories", []),
            "contracts": getattr(self._facts, "contracts", []),
            "enums": getattr(self._facts, "enums", []),
            "requests": getattr(self._facts, "form_requests", []),
        }
        for layer, items in semantic_layers.items():
            if items:
                detected_layers.add(layer)

        controller_hits = max(controller_hits, len(getattr(self._facts, "controllers", []) or []))
        model_hits = max(model_hits, len(getattr(self._facts, "models", []) or []))
        for cls in getattr(self._facts, "classes", []) or []:
            namespace = str(getattr(cls, "namespace", "") or "").lower().replace("/", "\\")
            name = str(getattr(cls, "name", "") or "")
            parent = str(getattr(cls, "extends", "") or "").replace("/", "\\").split("\\")[-1].lower()
            namespace_tokens = {
                token
                for token in namespace.split("\\")
                if token
            }
            if name.lower().endswith("action") or namespace_tokens & {"action", "actions", "usecase", "usecases"}:
                detected_layers.add("actions")
            if re.search(r"(?:DTO|Data|Payload|ValueObject|TransferObject)$", name, re.IGNORECASE):
                detected_layers.add("dto")
            if parent.endswith("serviceprovider"):
                detected_layers.add("providers")
            if parent.endswith("jsonresource") or name.lower().endswith("resource"):
                detected_layers.add("resources")
            if any(marker in f"\\{namespace}\\" for marker in ("\\domain\\", "\\domains\\", "\\module\\", "\\modules\\")):
                modular_root_hits += 1

        api_routes = [
            route
            for route in (getattr(self._facts, "routes", []) or [])
            if str(getattr(route, "uri", "") or "").strip("/").lower().startswith("api/")
            or "api" in " ".join(str(item or "").lower() for item in (getattr(route, "middleware", []) or []))
        ]
        if api_routes:
            api_controller_hits = max(api_controller_hits, len({str(route.controller or "") for route in api_routes if route.controller}))

        has_core_layers = {"actions", "services"}.issubset(detected_layers)
        has_supporting_layers = bool({"repositories", "dto", "providers", "contracts", "enums"} & detected_layers)
        has_data_boundary = "repositories" in detected_layers or "contracts" in detected_layers
        layered_score = 0
        if has_core_layers:
            layered_score += 2
        if has_supporting_layers:
            layered_score += 1
        if has_data_boundary:
            layered_score += 1
        if len(detected_layers) >= 4:
            layered_score += 1

        modular_score = 0
        if modular_root_hits >= 2:
            modular_score += 2
        if modular_root_hits >= 4:
            modular_score += 1
        if modular_root_hits >= 2 and has_core_layers:
            modular_score += 1
        if modular_root_hits >= 2 and controller_hits >= 1:
            modular_score += 1

        has_api_routes = bool(getattr(self.project_info, "has_api_routes", False))
        has_web_routes = bool(getattr(self.project_info, "has_web_routes", False))
        has_blade_views = bool(getattr(self.project_info, "has_blade_views", False))
        api_score = 0
        if project_type == "laravel_api":
            api_score += 2
        if has_api_routes:
            api_score += 2
        if not has_blade_views:
            api_score += 1
        if api_controller_hits >= 1:
            api_score += 1
        if api_resource_hits >= 1:
            api_score += 1
        if not has_web_routes:
            api_score += 1

        mvc_score = 0
        if controller_hits >= 1 and model_hits >= 1:
            mvc_score += 1
        if has_web_routes and has_blade_views:
            mvc_score += 1
        if len(detected_layers) <= 1:
            mvc_score += 1
        if modular_root_hits == 0 and layered_score <= 2 and api_score <= 2:
            mvc_score += 1

        signals.extend(
            [
                f"framework={framework}",
                f"layered_score={layered_score}",
                f"modular_score={modular_score}",
                f"api_score={api_score}",
                f"mvc_score={mvc_score}",
                f"layers={','.join(sorted(detected_layers)) or 'none'}",
            ],
        )

        profile = "unknown"
        if framework != "laravel":
            profile = "unknown"
        elif modular_score >= 3 and modular_score >= api_score and modular_score >= layered_score:
            profile = "modular"
        elif api_score >= 4 and api_score > layered_score and api_score >= mvc_score:
            profile = "api-first"
        elif layered_score >= 3:
            profile = "layered"
        elif mvc_score >= 2:
            profile = "mvc"

        score_map = {
            "layered": layered_score,
            "modular": modular_score,
            "api-first": api_score,
            "mvc": mvc_score,
        }
        selected_score = int(score_map.get(profile, 0))
        runner_up_profile = "unknown"
        runner_up_score = 0
        for candidate, score in sorted(score_map.items(), key=lambda item: item[1], reverse=True):
            if candidate == profile:
                continue
            runner_up_profile = candidate
            runner_up_score = int(score)
            break

        confidence_kind = "unknown"
        confidence = 0.0
        if framework == "laravel" and profile != "unknown":
            if profile == "layered":
                structural_markers = sum(
                    [
                        int(has_core_layers),
                        int(has_supporting_layers),
                        int(has_data_boundary),
                        int(len(detected_layers) >= 4),
                    ],
                )
                confidence_kind = "structural" if structural_markers >= 2 else "heuristic"
            elif profile == "modular":
                structural_markers = sum(
                    [
                        int(modular_root_hits >= 2),
                        int(has_core_layers),
                        int(controller_hits >= 1),
                    ],
                )
                confidence_kind = "structural" if structural_markers >= 2 else "heuristic"
            elif profile == "api-first":
                structural_markers = sum(
                    [
                        int(has_api_routes),
                        int(api_controller_hits >= 1 or api_resource_hits >= 1),
                        int(not has_blade_views),
                    ],
                )
                confidence_kind = "structural" if structural_markers >= 2 else "heuristic"
            elif profile == "mvc":
                structural_markers = sum(
                    [
                        int(controller_hits >= 1),
                        int(model_hits >= 1),
                        int(has_web_routes),
                        int(has_blade_views),
                    ],
                )
                confidence_kind = "structural" if structural_markers >= 3 else "heuristic"

            base_confidence = 0.62 + (0.06 * min(selected_score, 5)) + (0.03 * max(0, selected_score - runner_up_score))
            confidence = min(0.98, base_confidence)
            if confidence_kind == "structural":
                confidence = max(confidence, 0.86)
            else:
                confidence = min(confidence, 0.79)

        broad_mode = "layered" if profile in {"layered", "modular"} else ("mvc" if profile == "mvc" else "unknown")
        debug = {
            "framework": framework,
            "selected_profile": profile,
            "scores": score_map,
            "selected_score": selected_score,
            "runner_up_profile": runner_up_profile,
            "runner_up_score": runner_up_score,
            "controller_hits": controller_hits,
            "model_hits": model_hits,
            "api_controller_hits": api_controller_hits,
            "api_resource_hits": api_resource_hits,
            "modular_root_hits": modular_root_hits,
            "has_api_routes": has_api_routes,
            "has_web_routes": has_web_routes,
            "has_blade_views": has_blade_views,
            "detected_layers": sorted(detected_layers),
        }
        signals.extend(
            [
                f"profile={profile}",
                f"profile_confidence={confidence:.2f}",
                f"profile_confidence_kind={confidence_kind}",
            ],
        )
        return {
            "framework": framework,
            "profile": profile,
            "broad_mode": broad_mode,
            "layers": sorted(detected_layers),
            "signals": signals,
            "confidence": round(confidence, 2),
            "confidence_kind": confidence_kind,
            "debug": debug,
        }

    def _detect_project_business_context(self, backend_context: dict[str, object]) -> dict[str, object]:
        project_type = str(
            getattr(getattr(self.project_info, "project_type", None), "value", "")
            or getattr(self.project_info, "project_type", "")
            or "",
        ).lower()
        framework = str(backend_context.get("framework", "unknown") or "unknown").lower()
        if framework != "laravel":
            return {
                "project_type": "unknown",
                "confidence": 0.0,
                "confidence_kind": "unknown",
                "signals": ["framework!=laravel"],
                "debug": {},
            }

        score: dict[str, int] = {
            "saas_platform": 0,
            "internal_admin_system": 0,
            "clinic_erp_management": 0,
            "api_backend": 0,
            "realtime_game_control_platform": 0,
            "public_website_with_dashboard": 0,
            "portal_based_business_app": 0,
        }
        structural_hits = dict.fromkeys(score.keys(), 0)
        heuristic_hits = dict.fromkeys(score.keys(), 0)
        signals: list[str] = []

        features = {str(item or "").lower() for item in (getattr(self.project_info, "features", []) or [])}
        packages = {str(key or "").lower() for key in (getattr(self.project_info, "packages", {}) or {})}
        file_paths = [str(path or "").lower().replace("\\", "/") for path in (getattr(self._facts, "files", []) or [])]
        route_tokens = [
            " ".join(
                [
                    str(getattr(route, "uri", "") or ""),
                    str(getattr(route, "controller", "") or ""),
                    str(getattr(route, "action", "") or ""),
                ],
            ).lower()
            for route in (getattr(self._facts, "routes", []) or [])
        ]

        def _bump(kind: str, points: int, signal: str, *, structural: bool = False) -> None:
            if kind not in score:
                return
            score[kind] += int(points)
            signals.append(signal)
            if structural:
                structural_hits[kind] += 1
            else:
                heuristic_hits[kind] += 1

        def _paths_with_any(markers: tuple[str, ...]) -> int:
            return sum(1 for path in file_paths if any(marker in path for marker in markers))

        def _routes_with_any(markers: tuple[str, ...]) -> int:
            return sum(1 for route in route_tokens if any(marker in route for marker in markers))

        # API backend.
        if project_type == "laravel_api":
            _bump("api_backend", 2, "project_type=laravel_api", structural=True)
        if bool(getattr(self.project_info, "has_api_routes", False)):
            _bump("api_backend", 2, "has_api_routes", structural=True)
        if not bool(getattr(self.project_info, "has_blade_views", False)):
            _bump("api_backend", 1, "no_blade_views", structural=True)

        # SaaS / billing.
        if any(pkg in packages for pkg in ("laravel/cashier", "stripe/stripe-php")) or "cashier" in features:
            _bump("saas_platform", 2, "cashier_or_billing_package", structural=True)
        subscription_hits = _paths_with_any(("/subscription", "/subscriptions", "/plan", "/plans", "/quota", "/billing"))
        if subscription_hits >= 2:
            _bump("saas_platform", 2, f"subscription_paths={subscription_hits}", structural=True)
        elif subscription_hits == 1:
            _bump("saas_platform", 1, "subscription_path=1")
        if _routes_with_any(("trial", "subscribe", "billing", "invoice", "checkout", "cancel-subscription")) >= 2:
            _bump("saas_platform", 1, "subscription_route_terms")

        # Realtime / game / control.
        websocket_hits = _paths_with_any(("/websocket", "/socket", "/realtime", "/broadcast", "/game", "/gameserver"))
        if websocket_hits >= 2:
            _bump("realtime_game_control_platform", 2, f"websocket_paths={websocket_hits}", structural=True)
        elif websocket_hits == 1:
            _bump("realtime_game_control_platform", 1, "websocket_path=1")
        should_broadcast_hits = 0
        for cls in getattr(self._facts, "classes", []) or []:
            impls = [str(item or "").lower() for item in (getattr(cls, "implements", []) or [])]
            fqcn = str(getattr(cls, "fqcn", "") or "").lower()
            if any("shouldbroadcast" in item for item in impls) or "shouldbroadcast" in fqcn:
                should_broadcast_hits += 1
        if should_broadcast_hits >= 1:
            _bump("realtime_game_control_platform", 2, f"should_broadcast={should_broadcast_hits}", structural=True)
        if _routes_with_any(("socket", "realtime", "game", "round", "presence", "channel")) >= 2:
            _bump("realtime_game_control_platform", 1, "realtime_route_terms")

        # Clinic / ERP / management.
        clinic_hits = _paths_with_any(("/patient", "/clinic", "/appointment", "/claims", "/inventory", "/invoice", "/lab-order", "/lab-orders"))
        if clinic_hits >= 3:
            _bump("clinic_erp_management", 2, f"clinic_workflow_paths={clinic_hits}", structural=True)
        elif clinic_hits >= 1:
            _bump("clinic_erp_management", 1, f"clinic_workflow_paths={clinic_hits}")
        if _routes_with_any(("patients", "appointments", "claims", "insurance", "inventory", "lab-orders")) >= 2:
            _bump("clinic_erp_management", 1, "clinic_route_terms")

        # Portal app.
        portal_hits = _paths_with_any(("/portal/", "/portals/", "/admin/", "/staff/", "/owner/"))
        if portal_hits >= 2:
            _bump("portal_based_business_app", 2, f"portal_paths={portal_hits}", structural=True)
        elif portal_hits == 1:
            _bump("portal_based_business_app", 1, "portal_path=1")
        if len(getattr(self._facts, "policies", []) or []) >= 2:
            _bump("portal_based_business_app", 1, "policy_count>=2", structural=True)
        if _routes_with_any(("portal", "admin", "staff", "owner", "customer")) >= 2:
            _bump("portal_based_business_app", 1, "portal_route_terms")

        # Public website + dashboard.
        if bool(getattr(self.project_info, "has_web_routes", False)) and bool(getattr(self.project_info, "has_blade_views", False)):
            _bump("public_website_with_dashboard", 1, "web_routes_and_blade", structural=True)
        public_route_hits = _routes_with_any(("home", "welcome", "pricing", "about", "contact"))
        dashboard_route_hits = _routes_with_any(("dashboard", "admin", "portal", "account"))
        if public_route_hits >= 2 and dashboard_route_hits >= 1:
            _bump("public_website_with_dashboard", 2, "public_and_dashboard_routes", structural=True)

        # Internal admin system (admin-heavy with low public marketing signal).
        admin_hits = _paths_with_any(("/admin/", "/management/", "/dashboard/")) + _routes_with_any(("admin", "management", "dashboard"))
        public_marketing_hits = _routes_with_any(("pricing", "about", "contact", "landing", "welcome"))
        if admin_hits >= 4 and public_marketing_hits <= 1:
            _bump("internal_admin_system", 2, "admin_dominant_low_public", structural=True)
        elif admin_hits >= 2 and public_marketing_hits == 0:
            _bump("internal_admin_system", 1, "admin_routes_without_public")

        selected = "unknown"
        selected_score = 0
        runner_up_score = 0
        for kind, value in sorted(score.items(), key=lambda item: item[1], reverse=True):
            if selected == "unknown":
                selected = kind
                selected_score = int(value)
            else:
                runner_up_score = int(value)
                break

        if selected_score < 2:
            selected = "unknown"

        confidence = 0.0
        confidence_kind = "unknown"
        if selected != "unknown":
            confidence_kind = "structural" if structural_hits.get(selected, 0) >= 2 else "heuristic"
            base = 0.58 + (0.07 * min(selected_score, 5)) + (0.03 * max(0, selected_score - runner_up_score))
            confidence = min(0.98, base)
            if confidence_kind == "structural":
                confidence = max(confidence, 0.84)
            else:
                confidence = min(confidence, 0.79)

        signals.extend(
            [
                f"project_type={selected}",
                f"project_type_confidence={confidence:.2f}",
                f"project_type_confidence_kind={confidence_kind}",
            ],
        )
        return {
            "project_type": selected,
            "confidence": round(confidence, 2),
            "confidence_kind": confidence_kind,
            "signals": signals[:24],
            "debug": {
                "scores": score,
                "structural_hits": structural_hits,
                "heuristic_hits": heuristic_hits,
                "selected_score": selected_score,
                "runner_up_score": runner_up_score,
                "project_type_input": project_type,
            },
        }

    def _detect_backend_capabilities(
        self,
        *,
        tenant_mode: str,
        tenant_signals: list[str],
        backend_context: dict[str, object],
        business_context: dict[str, object],
    ) -> dict[str, tuple[bool, float, list[str]]]:
        capabilities: dict[str, tuple[bool, float, list[str]]] = {}
        file_paths = [str(path or "").lower().replace("\\", "/") for path in (getattr(self._facts, "files", []) or [])]
        route_tokens = [
            " ".join(
                [
                    str(getattr(route, "uri", "") or ""),
                    " ".join(str(item or "") for item in (getattr(route, "middleware", []) or [])),
                ],
            ).lower()
            for route in (getattr(self._facts, "routes", []) or [])
        ]
        features = {str(item or "").lower() for item in (getattr(self.project_info, "features", []) or [])}
        packages = {str(key or "").lower() for key in (getattr(self.project_info, "packages", {}) or {})}

        def _mark(key: str, enabled: bool, confidence: float, evidence: list[str]) -> None:
            capabilities[key] = (
                bool(enabled),
                max(0.0, min(1.0, float(confidence or 0.0))),
                [str(item) for item in evidence if str(item or "").strip()],
            )

        def _paths_with_any(markers: tuple[str, ...]) -> int:
            return sum(1 for path in file_paths if any(marker in path for marker in markers))

        def _routes_with_any(markers: tuple[str, ...]) -> int:
            return sum(1 for token in route_tokens if any(marker in token for marker in markers))

        # Multi-tenant.
        multi_tenant_enabled = tenant_mode == "tenant"
        multi_tenant_conf = 0.92 if multi_tenant_enabled else (0.88 if tenant_mode == "non_tenant" else 0.45)
        _mark("multi_tenant", multi_tenant_enabled, multi_tenant_conf, tenant_signals[:8])

        # SaaS.
        saas_hits = 0
        saas_evidence: list[str] = []
        if any(pkg in packages for pkg in ("laravel/cashier", "stripe/stripe-php")) or "cashier" in features:
            saas_hits += 2
            saas_evidence.append("cashier_or_billing_package")
        term_hits = _paths_with_any(("/subscription", "/plan", "/quota", "/billing"))
        if term_hits >= 2:
            saas_hits += 2
            saas_evidence.append(f"subscription_paths={term_hits}")
        elif term_hits == 1:
            saas_hits += 1
            saas_evidence.append("subscription_path=1")
        _mark("saas", saas_hits >= 2, 0.5 + (0.12 * min(saas_hits, 3)), saas_evidence)

        # Realtime.
        realtime_hits = 0
        realtime_evidence: list[str] = []
        websocket_paths = _paths_with_any(("/websocket", "/socket", "/realtime", "/broadcast", "/game"))
        if websocket_paths >= 2:
            realtime_hits += 2
            realtime_evidence.append(f"websocket_paths={websocket_paths}")
        elif websocket_paths == 1:
            realtime_hits += 1
            realtime_evidence.append("websocket_path=1")
        broadcast_count = 0
        for cls in getattr(self._facts, "classes", []) or []:
            impls = [str(item or "").lower() for item in (getattr(cls, "implements", []) or [])]
            fqcn = str(getattr(cls, "fqcn", "") or "").lower()
            if any("shouldbroadcast" in item for item in impls) or "shouldbroadcast" in fqcn:
                broadcast_count += 1
        if broadcast_count > 0:
            realtime_hits += 2
            realtime_evidence.append(f"should_broadcast={broadcast_count}")
        _mark("realtime", realtime_hits >= 2, 0.5 + (0.12 * min(realtime_hits, 3)), realtime_evidence)

        # Billing.
        billing_hits = 0
        billing_evidence: list[str] = []
        payment_paths = _paths_with_any(("/billing", "/payment", "/payments", "/invoice", "/invoices", "/checkout"))
        if payment_paths >= 2:
            billing_hits += 2
            billing_evidence.append(f"payment_paths={payment_paths}")
        elif payment_paths == 1:
            billing_hits += 1
            billing_evidence.append("payment_path=1")
        if any(pkg in packages for pkg in ("laravel/cashier", "stripe/stripe-php", "paypal/paypal-checkout-sdk")):
            billing_hits += 2
            billing_evidence.append("billing_package")
        if _routes_with_any(("webhook", "payment", "invoice", "checkout")) >= 2:
            billing_hits += 1
            billing_evidence.append("payment_route_terms")
        _mark("billing", billing_hits >= 2, 0.5 + (0.12 * min(billing_hits, 3)), billing_evidence)

        # Multi-role portal.
        portal_hits = 0
        portal_evidence: list[str] = []
        if len(getattr(self._facts, "policies", []) or []) >= 1:
            portal_hits += 1
            portal_evidence.append("policy_classes_present")
        portal_path_hits = _paths_with_any(("/portal/", "/admin/", "/staff/", "/owner/", "/customer/"))
        if portal_path_hits >= 2:
            portal_hits += 2
            portal_evidence.append(f"portal_paths={portal_path_hits}")
        elif portal_path_hits == 1:
            portal_hits += 1
            portal_evidence.append("portal_path=1")
        if _routes_with_any(("role", "permission", "admin", "staff", "owner", "portal")) >= 2:
            portal_hits += 1
            portal_evidence.append("role_route_terms")
        _mark("multi_role_portal", portal_hits >= 2, 0.5 + (0.1 * min(portal_hits, 4)), portal_evidence)

        # Queue-heavy.
        queue_hits = 0
        queue_evidence: list[str] = []
        jobs_count = len(getattr(self._facts, "jobs", []) or [])
        listeners_count = len(getattr(self._facts, "listeners", []) or [])
        if jobs_count >= 3:
            queue_hits += 2
            queue_evidence.append(f"jobs_count={jobs_count}")
        elif jobs_count >= 1:
            queue_hits += 1
            queue_evidence.append(f"jobs_count={jobs_count}")
        if listeners_count >= 2:
            queue_hits += 1
            queue_evidence.append(f"listeners_count={listeners_count}")
        if any(feature in features for feature in ("horizon", "octane")):
            queue_hits += 1
            queue_evidence.append("queue_feature_package")
        _mark("queue_heavy", queue_hits >= 2, 0.5 + (0.1 * min(queue_hits, 4)), queue_evidence)

        # Public site + dashboard mixed.
        mixed_enabled = bool(getattr(self.project_info, "has_web_routes", False)) and bool(
            getattr(self.project_info, "has_blade_views", False),
        )
        mixed_evidence: list[str] = []
        if mixed_enabled:
            mixed_evidence.append("web_routes_and_blade")
        if _routes_with_any(("dashboard", "admin", "portal")) >= 1 and _routes_with_any(("welcome", "home", "pricing", "about", "contact")) >= 1:
            mixed_evidence.append("dashboard_and_public_routes")
        _mark("mixed_public_dashboard", mixed_enabled, 0.78 if mixed_enabled else 0.3, mixed_evidence)

        # Public marketing site.
        marketing_hits = 0
        marketing_evidence: list[str] = []
        if _routes_with_any(("pricing", "contact", "about", "landing", "welcome")) >= 2:
            marketing_hits += 2
            marketing_evidence.append("marketing_routes")
        marketing_paths = _paths_with_any(("/welcome", "/landing", "/marketing", "/pricing", "/about", "/contact"))
        if marketing_paths >= 2:
            marketing_hits += 1
            marketing_evidence.append(f"marketing_paths={marketing_paths}")
        _mark("public_marketing_site", marketing_hits >= 2, 0.5 + (0.1 * min(marketing_hits, 3)), marketing_evidence)

        # Notifications-heavy.
        notifications_hits = 0
        notifications_evidence: list[str] = []
        notifications_paths = _paths_with_any(("/notifications", "/messaging", "/communication", "/mail", "/sms"))
        if notifications_paths >= 2:
            notifications_hits += 2
            notifications_evidence.append(f"notifications_paths={notifications_paths}")
        elif notifications_paths == 1:
            notifications_hits += 1
            notifications_evidence.append("notifications_path=1")
        notification_classes = len(
            [c for c in (getattr(self._facts, "classes", []) or []) if "notification" in str(getattr(c, "name", "")).lower()],
        )
        if notification_classes >= 1:
            notifications_hits += 1
            notifications_evidence.append(f"notification_classes={notification_classes}")
        _mark("notifications_heavy", notifications_hits >= 2, 0.5 + (0.1 * min(notifications_hits, 3)), notifications_evidence)

        # External integrations-heavy.
        integration_hits = 0
        integration_evidence: list[str] = []
        integration_paths = _paths_with_any(("/integrations", "/integration", "/providers", "/provider", "/webhooks", "/callbacks"))
        if integration_paths >= 2:
            integration_hits += 2
            integration_evidence.append(f"integration_paths={integration_paths}")
        elif integration_paths == 1:
            integration_hits += 1
            integration_evidence.append("integration_path=1")
        if _routes_with_any(("webhook", "callback", "stripe", "twilio", "paymob", "slack")) >= 2:
            integration_hits += 1
            integration_evidence.append("provider_route_terms")
        _mark("external_integrations_heavy", integration_hits >= 2, 0.5 + (0.1 * min(integration_hits, 3)), integration_evidence)

        # File upload/storage-heavy.
        upload_hits = 0
        upload_evidence: list[str] = []
        upload_paths = _paths_with_any(
            (
                "/upload",
                "/uploads",
                "/media",
                "/attachment",
                "/attachments",
                "/document",
                "/documents",
                "/archive",
                "/archives",
                "/storage",
                "/files",
            ),
        )
        if upload_paths >= 3:
            upload_hits += 2
            upload_evidence.append(f"upload_paths={upload_paths}")
        elif upload_paths >= 1:
            upload_hits += 1
            upload_evidence.append(f"upload_paths={upload_paths}")
        if _routes_with_any(("upload", "download", "attachment", "media", "avatar", "document", "archive")) >= 2:
            upload_hits += 1
            upload_evidence.append("upload_route_terms")
        if any(feature in features for feature in ("s3", "media-library", "flysystem", "spatie/laravel-medialibrary")):
            upload_hits += 1
            upload_evidence.append("storage_feature_package")
        _mark("file_upload_storage_heavy", upload_hits >= 2, 0.5 + (0.1 * min(upload_hits, 4)), upload_evidence)

        # Keep project-type and architecture signals in capability evidence for explainability.
        project_kind = str(business_context.get("project_type", "unknown") or "unknown")
        arch_kind = str(backend_context.get("profile", "unknown") or "unknown")
        for key, (enabled, confidence, evidence) in list(capabilities.items()):
            enrich = list(evidence or [])
            enrich.append(f"business_context={project_kind}")
            enrich.append(f"architecture_profile={arch_kind}")
            capabilities[key] = (enabled, confidence, enrich[:10])

        return capabilities

    def _detect_team_expectations(
        self,
        *,
        backend_context: dict[str, object],
        detected_capabilities: dict[str, tuple[bool, float, list[str]]],
    ) -> dict[str, tuple[bool, float, list[str]]]:
        expectations: dict[str, tuple[bool, float, list[str]]] = {}
        architecture_profile = str(backend_context.get("profile", "unknown") or "unknown")
        layers = {str(layer or "").lower() for layer in (backend_context.get("layers", []) or [])}

        controller_fqcns = {str(c.fqcn or "") for c in (getattr(self._facts, "controllers", []) or [])}
        controller_methods = [
            m
            for m in (getattr(self._facts, "methods", []) or [])
            if (str(getattr(m, "class_fqcn", "") or "") in controller_fqcns) and not str(getattr(m, "name", "")).startswith("__")
        ]
        delegation_markers = ("->execute(", "->handle(", "->run(", "service->", "action->", "coordinator->")
        delegated_methods = 0
        for method in controller_methods:
            calls = [str(call or "").lower() for call in (getattr(method, "call_sites", []) or [])]
            if any(any(marker in call for marker in delegation_markers) for call in calls):
                delegated_methods += 1
        controller_delegation_ratio = (
            (delegated_methods / len(controller_methods))
            if controller_methods
            else 0.0
        )

        validations = getattr(self._facts, "validations", []) or []
        form_request_count = sum(
            1 for validation in validations if str(getattr(validation, "validation_type", "")).lower() == "form_request"
        )
        inline_validation_count = sum(
            1 for validation in validations if str(getattr(validation, "validation_type", "")).lower() == "inline"
        )

        has_resource_files = any(
            "/http/resources/" in str(path or "").lower().replace("\\", "/")
            for path in (getattr(self._facts, "files", []) or [])
        ) or any(
            str(getattr(class_info, "name", "") or "").lower().endswith("resource")
            or str(getattr(class_info, "extends", "") or "").replace("/", "\\").split("\\")[-1].lower().endswith("jsonresource")
            for class_info in (getattr(self._facts, "classes", []) or [])
        )

        def _mark(key: str, enabled: bool, confidence: float, evidence: list[str]) -> None:
            expectations[key] = (
                bool(enabled),
                max(0.0, min(1.0, float(confidence or 0.0))),
                [str(item) for item in evidence if str(item or "").strip()][:8],
            )

        thin_controllers_enabled = (
            architecture_profile in {"layered", "modular", "api-first"}
            and controller_delegation_ratio >= 0.45
            and len(controller_methods) >= 2
        )
        _mark(
            "thin_controllers",
            thin_controllers_enabled,
            0.6 + (0.3 * min(1.0, controller_delegation_ratio)),
            [f"controller_delegation_ratio={controller_delegation_ratio:.2f}", f"architecture_profile={architecture_profile}"],
        )

        form_requests_expected = form_request_count >= max(2, inline_validation_count)
        _mark(
            "form_requests_expected",
            form_requests_expected,
            0.7 if form_requests_expected else 0.35,
            [f"form_request_validations={form_request_count}", f"inline_validations={inline_validation_count}"],
        )

        services_actions_expected = "services" in layers or "actions" in layers
        _mark(
            "services_actions_expected",
            services_actions_expected,
            0.82 if services_actions_expected else 0.3,
            [f"layers={','.join(sorted(layers)) or 'none'}"],
        )

        repositories_expected = "repositories" in layers or bool(getattr(self._facts, "repositories", []))
        _mark(
            "repositories_expected",
            repositories_expected,
            0.8 if repositories_expected else 0.28,
            [f"repository_count={len(getattr(self._facts, 'repositories', []) or [])}"],
        )

        resources_expected = architecture_profile == "api-first" or has_resource_files
        _mark(
            "resources_expected",
            resources_expected,
            0.78 if resources_expected else 0.3,
            [f"has_resource_files={int(has_resource_files)}", f"architecture_profile={architecture_profile}"],
        )

        data_object_classes = []
        for class_info in (getattr(self._facts, "classes", []) or []):
            name = str(getattr(class_info, "name", "") or "")
            fqcn = str(getattr(class_info, "fqcn", "") or "")
            # Class names are semantic evidence. Requiring a particular folder
            # for conventional names such as CreateOrderData simply recreates
            # the path dependence this context layer is meant to remove.
            explicit_name = bool(
                re.search(r"(?:DTO|Data|Payload|ValueObject|TransferObject)$", name, re.IGNORECASE)
            )
            if explicit_name:
                data_object_classes.append(fqcn or name)
        dto_layer_signal = bool({"dto", "data", "value-objects"}.intersection(layers))
        dto_expected = dto_layer_signal or bool(data_object_classes)
        _mark(
            "dto_data_objects_preferred",
            dto_expected,
            min(0.92, 0.74 + (0.04 * min(len(data_object_classes), 4))) if dto_expected else 0.3,
            [
                f"has_data_object_layer={int(dto_layer_signal)}",
                f"data_object_classes={len(data_object_classes)}",
                *[f"data_object={name}" for name in data_object_classes[:3]],
            ],
        )

        # Reinforce standards for heavy portal/business apps.
        portal_enabled = bool((detected_capabilities.get("multi_role_portal") or (False, 0.0, []))[0])
        if portal_enabled and "thin_controllers" in expectations:
            enabled, confidence, evidence = expectations["thin_controllers"]
            expectations["thin_controllers"] = (
                bool(enabled),
                min(0.95, max(confidence, 0.72)),
                [*evidence, "multi_role_portal=true"][:8],
            )

        return expectations

    def _normalize_context_key(self, value: object) -> str | None:
        text = str(value or "").strip().lower()
        return text or None

    def _normalize_bool_map(self, value: object) -> dict[str, bool]:
        if not isinstance(value, dict):
            return {}
        out: dict[str, bool] = {}
        for key, raw in value.items():
            name = str(key or "").strip().lower()
            if not name:
                continue
            if isinstance(raw, bool):
                out[name] = raw
                continue
            if isinstance(raw, (int, float)):
                out[name] = bool(raw)
                continue
            raw_str = str(raw or "").strip().lower()
            if raw_str in {"true", "1", "yes", "on"}:
                out[name] = True
            elif raw_str in {"false", "0", "no", "off"}:
                out[name] = False
        return out

    def _context_resolution_signals(self, context) -> list[str]:
        caps = []
        for key, payload in (getattr(context, "backend_capabilities", {}) or {}).items():
            if isinstance(payload, dict) and bool(payload.get("enabled", False)):
                caps.append(str(key))
        standards = []
        for key, payload in (getattr(context, "backend_team_expectations", {}) or {}).items():
            if isinstance(payload, dict) and bool(payload.get("enabled", False)):
                standards.append(str(key))
        return [
            f"framework={getattr(context, 'backend_framework', 'unknown')}",
            f"project_type={getattr(context, 'project_business_context', 'unknown')}",
            f"project_type_source={getattr(context, 'project_business_source', 'default')}",
            f"profile={getattr(context, 'backend_architecture_profile', 'unknown')}",
            f"profile_source={getattr(context, 'backend_profile_source', 'default')}",
            f"capabilities={','.join(sorted(caps)) or 'none'}",
            f"team_expectations={','.join(sorted(standards)) or 'none'}",
        ]

    def _detect_react_matrix_context(self) -> dict[str, object]:
        """Derive static React context signals for react_context_matrix calibration."""
        inertia_detected = False
        next_detected = False
        context_provider_count = 0
        for comp in getattr(self._facts, "react_components", []) or []:
            imports = [str(item or "").lower() for item in (getattr(comp, "imports", []) or [])]
            if any("@inertiajs" in item for item in imports):
                inertia_detected = True
            if any("next/router" in item or "next/navigation" in item for item in imports):
                next_detected = True

        if not inertia_detected and not next_detected:
            for rel_path in getattr(self._facts, "files", []) or []:
                low = str(rel_path or "").lower()
                if not low.endswith((".tsx", ".ts", ".jsx", ".js")):
                    continue
                content = self._read_project_file(str(rel_path))
                if "@inertiajs" in content:
                    inertia_detected = True
                if "next/router" in content or "next/navigation" in content:
                    next_detected = True
                if "createContext(" in content or ".Provider" in content:
                    context_provider_count += 1

        if inertia_detected:
            project_type = "inertia_spa"
            project_type_conf = 0.9
            project_type_kind = "structural"
        elif next_detected:
            project_type = "next_js"
            project_type_conf = 0.88
            project_type_kind = "structural"
        else:
            project_type = "standalone"
            project_type_conf = 0.72
            project_type_kind = "heuristic"

        npm_packages = {str(k).lower() for k in (getattr(self.project_info, "npm_packages", {}) or {})}
        design_system_markers = (
            "shadcn",
            "@radix-ui",
            "@chakra-ui",
            "@mui",
            "material-ui",
        )
        has_design_system = any(any(marker in pkg for marker in design_system_markers) for pkg in npm_packages)

        public_route_count = 0
        private_route_count = 0
        for route in getattr(self._facts, "routes", []) or []:
            middleware_text = " ".join(str(item or "").lower() for item in (getattr(route, "middleware", []) or []))
            if "auth" in middleware_text:
                private_route_count += 1
            else:
                public_route_count += 1
        is_public_facing = public_route_count > 0 and public_route_count >= private_route_count

        tsconfig_strict = False
        tsconfig = self.project_path / "tsconfig.json"
        if tsconfig.exists():
            try:
                import json

                payload = json.loads(tsconfig.read_text(encoding="utf-8", errors="replace"))
                compiler_options = payload.get("compilerOptions", {}) if isinstance(payload, dict) else {}
                tsconfig_strict = bool(isinstance(compiler_options, dict) and compiler_options.get("strict") is True)
            except Exception:
                tsconfig_strict = False

        route_count = len(getattr(self._facts, "routes", []) or [])
        if route_count == 0:
            route_like_files = 0
            for rel_path in getattr(self._facts, "files", []) or []:
                low = str(rel_path or "").lower().replace("\\", "/")
                if "/pages/" in low or "/routes/" in low:
                    route_like_files += 1
            route_count = route_like_files

        capabilities = {
            "has_design_system": (
                has_design_system,
                0.88 if has_design_system else 0.62,
                ["design_system_packages_detected" if has_design_system else "design_system_packages_not_detected"],
            ),
            "is_public_facing": (
                is_public_facing,
                0.84 if is_public_facing else 0.64,
                [f"public_routes={public_route_count}", f"private_routes={private_route_count}"],
            ),
            "typescript_strict": (
                tsconfig_strict,
                0.9 if tsconfig_strict else 0.7,
                [f"tsconfig_strict={int(tsconfig_strict)}"],
            ),
            "context_provider_count_high": (
                context_provider_count > 5,
                0.8,
                [f"context_provider_count={context_provider_count}"],
            ),
            "route_count_large": (
                route_count >= 10,
                0.82,
                [f"route_count={route_count}"],
            ),
        }

        return {
            "project_type": project_type,
            "project_type_confidence": project_type_conf,
            "project_type_confidence_kind": project_type_kind,
            "profile": "component-driven",
            "profile_confidence": 0.72,
            "profile_confidence_kind": "heuristic",
            "capabilities": capabilities,
        }

    def _detect_react_structure_context(self) -> tuple[str, list[str]]:
        import re

        category_roots = {"hooks", "services", "utils", "helpers", "types", "constants", "schemas", "validators", "lib", "api", "client", "clients", "interfaces", "models", "composables"}
        feature_roots = {"features", "feature", "domains", "domain", "modules", "module"}
        presentational_roots = {"pages", "page", "layouts", "layout", "components", "component", "screens", "screen", "widgets", "widget", "views", "view"}
        shared_presentational_roots = {"components", "layouts", "widgets"}
        shared_roots = {"shared", "common", "core"}
        generic_roots = {"src", "app", "resources", "js", "ts", "frontend", "client", "web", "ui"}
        support_dirs = category_roots | {"services", "service", "utils", "util", "helpers", "helper", "types", "type", "constants", "constant", "schemas", "schema", "validators", "validator", "lib", "api", "client", "clients", "interfaces", "models", "composables"}
        support_name_re = re.compile(r"(^use[A-Z])|((?:utils?|helpers?|services?|types?|constants?|schemas?|validators?)$)", re.IGNORECASE)

        frontend_files = [
            str(path or "")
            for path in (getattr(self._facts, "files", []) or [])
            if str(path or "").lower().endswith((".js", ".jsx", ".ts", ".tsx"))
        ]
        category_root_hits = 0
        feature_root_hits = 0
        colocated_support_hits = 0
        shared_presentational_hits = 0
        detected_shared_roots: set[str] = set()

        for file_path in frontend_files:
            segments = self._strip_frontend_root_segments(file_path)
            if not segments:
                continue
            first = segments[0].lower()
            stem = Path(file_path).stem

            if first in category_roots:
                category_root_hits += 1
                detected_shared_roots.add(first)
            elif first in shared_presentational_roots and len(segments) > 1:
                shared_presentational_hits += 1
                detected_shared_roots.add(first)
            elif first in shared_roots:
                detected_shared_roots.add(first)

            if first in feature_roots:
                feature_root_hits += 1

            if first in presentational_roots and (support_name_re.search(stem) or any(seg.lower() in support_dirs for seg in segments[1:-1])):
                colocated_support_hits += 1

            if len(segments) > 1 and segments[0].lower() in category_roots and segments[1].lower() not in generic_roots:
                detected_shared_roots.add(f"{segments[0].lower()}/{segments[1].lower()}")

        if (feature_root_hits >= 2 and category_root_hits >= 2) or (colocated_support_hits >= 2 and category_root_hits >= 1):
            return ("hybrid", sorted(detected_shared_roots))
        if (feature_root_hits >= 1 or colocated_support_hits >= 2) and (category_root_hits >= 1 or shared_presentational_hits >= 2):
            return ("hybrid", sorted(detected_shared_roots))
        if feature_root_hits >= 2 or colocated_support_hits >= 3:
            return ("feature-first", sorted(detected_shared_roots))
        if category_root_hits >= 3:
            return ("category-based", sorted(detected_shared_roots))
        return ("unknown", sorted(detected_shared_roots))

    def _detect_i18n_context(self) -> tuple[bool, list[str]]:
        import re

        helpers: set[str] = set()
        has_i18n = False
        package_markers = {
            "i18next": "i18next",
            "react-i18next": "useTranslation",
            "react-intl": "formatMessage",
            "@lingui": "lingui",
            "next-intl": "next-intl",
        }

        for rel_path in getattr(self._facts, "files", []) or []:
            low = str(rel_path or "").lower().replace("\\", "/")
            if any(marker in low for marker in ("/lang/", "/locales/", "/i18n/", "/translations/")):
                has_i18n = True
            if low.endswith("package.json"):
                content = self._read_project_file(str(rel_path))
                low_content = content.lower()
                for marker, helper in package_markers.items():
                    if marker in low_content:
                        has_i18n = True
                        helpers.add(helper)

        for rel_path in list(getattr(self._facts, "files", []) or [])[:120]:
            low = str(rel_path or "").lower()
            if not low.endswith((".js", ".jsx", ".ts", ".tsx")):
                continue
            content = self._read_project_file(str(rel_path))
            if not content:
                continue
            if "useTranslation" in content:
                has_i18n = True
                helpers.add("useTranslation")
            if "formatMessage(" in content:
                has_i18n = True
                helpers.add("formatMessage")
            if "<Trans" in content:
                has_i18n = True
                helpers.add("<Trans")
            if re.search(r"\bt\s*\(\s*['\"]", content):
                has_i18n = True
                helpers.add("t")

        return has_i18n, sorted(helpers)

    def _detect_custom_head_wrappers(self) -> list[str]:
        import re

        wrappers: set[str] = set()
        component_name_re = re.compile(r"\bexport\s+(?:default\s+)?(?:function|const)\s+([A-Z][A-Za-z0-9_]*)")
        name_hint_re = re.compile(r"(Head|Seo|Meta|MetaTags)$")

        for rel_path in getattr(self._facts, "files", []) or []:
            low = str(rel_path or "").lower().replace("\\", "/")
            if not low.endswith((".js", ".jsx", ".ts", ".tsx")):
                continue
            if not any(token in low for token in ("/seo/", "/head/", "/meta/", "seo", "head", "meta")):
                continue
            content = self._read_project_file(str(rel_path))
            if not content:
                continue
            for name in component_name_re.findall(content):
                if name == "Head":
                    continue
                if name_hint_re.search(name):
                    wrappers.add(name)

        return sorted(wrappers)

    def _detect_auth_flow_paths(self) -> list[str]:
        auth_markers = ("auth", "login", "logout", "register", "password", "reset", "forgot", "verify", "verification", "twofactor", "confirm")
        found: set[str] = set()

        for rel_path in getattr(self._facts, "files", []) or []:
            low = str(rel_path or "").lower().replace("\\", "/")
            if any(marker in low for marker in auth_markers):
                found.add(str(rel_path))

        for route in getattr(self._facts, "routes", []) or []:
            route_bits = " ".join(
                [
                    str(getattr(route, "uri", "") or ""),
                    str(getattr(route, "controller", "") or ""),
                    str(getattr(route, "action", "") or ""),
                ],
            ).lower()
            if any(marker in route_bits for marker in auth_markers):
                if getattr(route, "file_path", None):
                    found.add(str(route.file_path))
                controller = str(getattr(route, "controller", "") or "").strip()
                action = str(getattr(route, "action", "") or "").strip()
                if controller and action:
                    found.add(f"{controller}::{action}")

        for method in getattr(self._facts, "methods", []) or []:
            method_bits = " ".join(
                [
                    str(getattr(method, "file_path", "") or ""),
                    str(getattr(method, "class_name", "") or ""),
                    str(getattr(method, "name", "") or ""),
                ],
            ).lower().replace("\\", "/")
            if any(marker in method_bits for marker in auth_markers):
                found.add(str(method.file_path))
                found.add(method.method_fqn)

        return sorted(found)

    def _detect_shared_infra_roots(self) -> list[str]:
        semantic_segments = {
            "providers",
            "console",
            "exceptions",
            "middleware",
            "policies",
            "listeners",
            "layouts",
            "components",
            "shared",
            "i18n",
            "hooks",
            "utils",
        }
        found: set[str] = set()
        for rel_path in getattr(self._facts, "files", []) or []:
            segments = [
                part
                for part in normalize_rel_path(str(rel_path or "")).split("/")
                if part
            ]
            for index, segment in enumerate(segments[:-1]):
                if segment.lower() in semantic_segments:
                    found.add("/".join(segments[: index + 1]))
                    break
        return sorted(found)

    def _strip_frontend_root_segments(self, file_path: str) -> list[str]:
        segments = [segment for segment in normalize_rel_path(file_path).split("/") if segment]
        prefix_pairs = (
            ("resources", "js"),
            ("resources", "ts"),
            ("frontend", "src"),
            ("client", "src"),
            ("web", "src"),
            ("ui", "src"),
        )
        for first, second in prefix_pairs:
            if len(segments) >= 2 and segments[0].lower() == first and segments[1].lower() == second:
                return segments[2:]
        if segments and segments[0].lower() in {"src", "app"}:
            return segments[1:]
        return segments

    def _read_project_file(self, rel_path: str) -> str:
        try:
            return (self.project_path / normalize_rel_path(rel_path)).read_text(encoding="utf-8", errors="replace")
        except Exception:
            return ""
