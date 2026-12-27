"""Blade template facts collector."""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import TYPE_CHECKING

from core.path_utils import normalize_rel_path
from core.source_store import read_text_cached
from schemas.facts import BladeQuery, BladeRawEcho

if TYPE_CHECKING:
    from analysis.facts_builder import FactsBuilder

logger = logging.getLogger(__name__)


class BladeCollector:
    """Collects facts from Blade template files."""

    def __init__(self, builder: FactsBuilder) -> None:
        self.builder = builder

    def process_file(self, file_path: Path) -> None:
        """Process Blade template for queries and issues."""
        try:
            content = read_text_cached(
                file_path,
                max_size_bytes=self.builder._max_scan_bytes(file_path),
            )
            file_hash = self.builder._get_file_hash(content)
            rel_path = normalize_rel_path(str(file_path.relative_to(self.builder.project_path)))

            self.builder._register_source_file(rel_path, file_hash)

            # Detect queries and echoes outside the lock (inner methods have their own locks).
            self.detect_blade_queries(rel_path, content)
            self.detect_blade_raw_echoes(rel_path, content)

        except Exception as e:
            logger.warning(f"Error processing {file_path}: {e}")
            with self.builder._lock:
                self.builder.progress.errors.append(f"{file_path}: {e}")

    def detect_blade_queries(self, file_path: str, content: str) -> None:
        """Detect database queries in Blade templates."""
        methods = r"(?:where|find|all|get|first|count|sum|avg|max|min|pluck|exists|paginate|query)"
        model = r"(?:\\?App\\Models\\)?[A-Z]\w*"
        query_patterns = [
            rf"{model}::(?:{methods})",
            rf"\{{\{{\s*{model}::(?:{methods})",
            rf"@foreach\s*\(\s*{model}::(?:{methods})",
            r"DB::(?:table|select|statement|raw)",
            r"\{\{\s*DB::(?:table|select|statement|raw)",
            r"@foreach\s*\(\s*DB::(?:table|select|statement|raw)",
        ]

        for pattern in query_patterns:
            for match in re.finditer(pattern, content):
                line_num = content[:match.start()].count("\n") + 1

                blade_query = BladeQuery(
                    file_path=file_path,
                    line_number=line_num,
                    query_snippet=match.group(0)[:100],
                )
                with self.builder._lock:
                    self.builder._facts.blade_queries.append(blade_query)

    def detect_blade_raw_echoes(self, file_path: str, content: str) -> None:
        """Detect `{!! ... !!}` raw output usages and mark request-derived ones."""
        pat = re.compile(r"\{\!\!\s*(?P<expr>.*?)\s*\!\!\}", re.DOTALL)
        reqish = re.compile(r"(\$request\b|request\s*\(|\$_(get|post|request)\b|old\s*\()", re.IGNORECASE)

        for m in pat.finditer(content):
            expr = (m.group("expr") or "").strip()
            if not expr:
                continue

            line_num = content[: m.start()].count("\n") + 1
            is_req = bool(reqish.search(expr))
            snippet = ("{!! " + expr + " !!}")[:200]

            with self.builder._lock:
                self.builder._facts.blade_raw_echos.append(
                    BladeRawEcho(
                        file_path=file_path,
                        line_number=line_num,
                        expression=expr[:200],
                        snippet=snippet,
                        is_request_derived=is_req,
                    ),
                )
