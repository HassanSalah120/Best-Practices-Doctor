"""Laravel sidecar files facts collector (migrations, routes, models, channels)."""

from __future__ import annotations

import logging
import posixpath
import re
from pathlib import Path
from typing import TYPE_CHECKING

from core.path_utils import normalize_rel_path
from core.project_inventory import inventory_paths
from core.source_store import read_text_cached
from schemas.facts import (
    BroadcastChannelDefinition,
    MigrationForeignKeyDefinition,
    MigrationIndexDefinition,
    MigrationTableChange,
    ModelAttributeConfig,
    RouteInfo,
)

if TYPE_CHECKING:
    from analysis.facts_builder import FactsBuilder

logger = logging.getLogger(__name__)


class SidecarCollector:
    """Collects facts from Laravel sidecars: migrations, route files, model configs, and channels."""

    def __init__(self, builder: FactsBuilder) -> None:
        self.builder = builder

    def process_sidecars(self) -> None:
        """Process Laravel migration sidecars excluded from standard scanning."""
        migration_files: dict[str, tuple[Path, str]] = {
            rel_path: (self.builder.project_path / Path(rel_path), content)
            for rel_path, content in self.builder._migration_sources.items()
        }
        sidecar_reads = 0
        skipped_by_cap = 0
        for rel_path, candidate in inventory_paths(self.builder.project_path, self.builder._get_project_inventory()):
            if candidate.suffix.lower() != ".php":
                continue
            normalized = normalize_rel_path(rel_path)
            if normalized in self.builder._registered_files:
                continue
            if normalized in self.builder._capped_out_files:
                skipped_by_cap += 1
                continue
            if not self.is_conventional_migration_sidecar(normalized):
                continue
            try:
                if candidate.stat().st_size > self.builder.max_file_size_kb * 1024:
                    continue
                content = read_text_cached(
                    candidate,
                    max_size_bytes=self.builder.max_file_size_kb * 1024,
                )
                sidecar_reads += 1
            except OSError:
                continue
            if not self.looks_like_migration_source(content):
                continue
            migration_files[normalized] = (candidate, content)

        self.builder._facts.analysis_stats.update(
            {
                "migration_candidates": len(migration_files),
                "migration_sidecar_reads": sidecar_reads,
                "migration_primary_reuse": len(self.builder._migration_sources),
                "migration_sidecar_skipped_by_file_cap": skipped_by_cap,
            },
        )
        for rel_path, (migration_file, content) in sorted(migration_files.items()):
            if self.builder._is_cancelled():
                return
            try:
                self.extract_migration_facts(rel_path, content)
            except Exception as exc:
                logger.warning(f"Error processing migration sidecar {migration_file}: {exc}")

    @staticmethod
    def looks_like_migration_source(content: str) -> bool:
        """Recognize Laravel migrations by code shape, independent of location."""
        low = (content or "").lower()
        return bool(
            "schema::" in low
            and re.search(
                r"\bextends\s+(?:\\?[\w\\]+\\)?Migration\b",
                content or "",
                re.IGNORECASE,
            )
        )

    @staticmethod
    def is_conventional_migration_sidecar(file_path: str) -> bool:
        """Identify only the framework directory excluded by the main scan."""
        normalized = "/" + normalize_rel_path(file_path).lower().strip("/")
        return "/database/migrations/" in normalized

    def extract_migration_facts(self, file_path: str, content: str) -> None:
        scope_content, scope_offset = self.migration_up_scope(content)
        low = scope_content.lower()
        guard_signals: list[str] = []
        if "schema::hascolumn" in low:
            guard_signals.append("schema_has_column")
        if "schema::hascolumns" in low:
            guard_signals.append("schema_has_columns")
        if "schema::hastable" in low:
            guard_signals.append("schema_has_table")
        if "db::transaction" in low:
            guard_signals.append("wrapped_in_transaction")

        body_call_re = re.compile(
            r"Schema::(?P<op>create|table)\s*\(\s*['\"](?P<table>[^'\"]+)['\"]\s*,\s*function\s*\([^)]*\)\s*\{",
            re.IGNORECASE,
        )
        drop_table_re = re.compile(r"Schema::dropIfExists\s*\(\s*['\"](?P<table>[^'\"]+)['\"]\s*\)", re.IGNORECASE)
        rename_table_re = re.compile(
            r"Schema::rename\s*\(\s*['\"](?P<from>[^'\"]+)['\"]\s*,\s*['\"](?P<to>[^'\"]+)['\"]\s*\)",
            re.IGNORECASE,
        )

        for match in drop_table_re.finditer(scope_content):
            self.builder._facts.migration_table_changes.append(
                MigrationTableChange(
                    file_path=file_path,
                    line_number=content.count("\n", 0, scope_offset + match.start()) + 1,
                    table_name=str(match.group("table") or "").strip(),
                    operation="drop_table",
                    snippet=" ".join(match.group(0).split())[:240],
                    guard_signals=list(guard_signals),
                ),
            )

        for match in rename_table_re.finditer(scope_content):
            self.builder._facts.migration_table_changes.append(
                MigrationTableChange(
                    file_path=file_path,
                    line_number=content.count("\n", 0, scope_offset + match.start()) + 1,
                    table_name=str(match.group("from") or "").strip(),
                    operation="rename_table",
                    target_name=str(match.group("to") or "").strip(),
                    snippet=" ".join(match.group(0).split())[:240],
                    guard_signals=list(guard_signals),
                ),
            )

        for match in body_call_re.finditer(scope_content):
            op = str(match.group("op") or "").lower()
            table_name = str(match.group("table") or "").strip()
            open_brace = match.end() - 1
            close_brace = self.find_matching_brace(scope_content, open_brace)
            if close_brace < 0:
                continue
            body = scope_content[open_brace + 1 : close_brace]
            line_number = content.count("\n", 0, scope_offset + match.start()) + 1
            self.builder._facts.migration_table_changes.append(
                MigrationTableChange(
                    file_path=file_path,
                    line_number=line_number,
                    table_name=table_name,
                    operation="create_table" if op == "create" else "alter_table",
                    snippet=f"Schema::{op}('{table_name}', ...)",
                    guard_signals=list(guard_signals),
                ),
            )
            self.extract_migration_body_facts(
                file_path=file_path,
                table_name=table_name,
                body=body,
                body_line_offset=content.count("\n", 0, scope_offset + open_brace + 1),
                guard_signals=guard_signals,
            )

    def migration_up_scope(self, content: str) -> tuple[str, int]:
        up_match = re.search(r"function\s+up\s*\([^)]*\)\s*(?::\s*[^{]+)?\{", content, re.IGNORECASE)
        if not up_match:
            return content, 0
        open_brace = up_match.end() - 1
        close_brace = self.find_matching_brace(content, open_brace)
        if close_brace < 0:
            return content[open_brace + 1 :], open_brace + 1
        return content[open_brace + 1 : close_brace], open_brace + 1

    def extract_migration_body_facts(
        self,
        *,
        file_path: str,
        table_name: str,
        body: str,
        body_line_offset: int,
        guard_signals: list[str],
    ) -> None:
        def _line_for(start: int) -> int:
            return body_line_offset + body[:start].count("\n") + 1

        column_re = re.compile(
            r"\$table->(?P<method>foreignId|foreignUuid|foreignUlid|unsignedBigInteger|unsignedInteger|unsignedSmallInteger|unsignedTinyInteger|uuid|ulid|string)\s*\(\s*(?P<args>[^)]*)\)\s*(?P<chain>[^;]*);",
            re.IGNORECASE | re.DOTALL,
        )
        foreign_for_re = re.compile(
            r"\$table->foreignIdFor\(\s*(?P<model>[A-Za-z0-9_:\\]+)\s*(?:,\s*['\"](?P<column>[^'\"]+)['\"])?\s*\)\s*(?P<chain>[^;]*);",
            re.IGNORECASE | re.DOTALL,
        )
        index_re = re.compile(
            r"\$table->(?P<kind>index|unique|primary|fullText|spatialIndex)\s*\(\s*(?P<args>[^)]*)\)",
            re.IGNORECASE | re.DOTALL,
        )
        foreign_re = re.compile(
            r"\$table->foreign\s*\(\s*(?P<args>[^)]*)\)\s*(?P<chain>[^;]*);",
            re.IGNORECASE | re.DOTALL,
        )
        rename_column_re = re.compile(
            r"\$table->renameColumn\(\s*['\"](?P<from>[^'\"]+)['\"]\s*,\s*['\"](?P<to>[^'\"]+)['\"]\s*\)",
            re.IGNORECASE,
        )
        drop_column_re = re.compile(
            r"\$table->dropColumn\(\s*(?P<args>[^)]*)\)",
            re.IGNORECASE | re.DOTALL,
        )

        for match in column_re.finditer(body):
            method = str(match.group("method") or "").strip()
            args = str(match.group("args") or "")
            chain = str(match.group("chain") or "")
            columns = self.parse_php_string_arguments(args)
            if not columns:
                continue
            line_number = _line_for(match.start())
            snippet = " ".join(match.group(0).split())[:240]
            is_change = "->change(" in chain.lower() or "->change;" in chain.lower() or chain.lower().rstrip().endswith("->change()")
            operation = "change_column" if is_change else "add_column"
            for column_name in columns[:1]:
                self.builder._facts.migration_table_changes.append(
                    MigrationTableChange(
                        file_path=file_path,
                        line_number=line_number,
                        table_name=table_name,
                        operation=operation,
                        column_name=column_name,
                        column_type=method,
                        snippet=snippet,
                        guard_signals=list(guard_signals),
                    ),
                )
                if any(marker in chain.lower() for marker in ("->index(", "->unique(", "->primary(")):
                    kind = "primary" if "->primary(" in chain.lower() else ("unique" if "->unique(" in chain.lower() else "index")
                    self.builder._facts.migration_indexes.append(
                        MigrationIndexDefinition(
                            file_path=file_path,
                            line_number=line_number,
                            table_name=table_name,
                            columns=[column_name],
                            kind=kind,
                            snippet=snippet,
                        ),
                    )
                if "->constrained(" in chain.lower() or "->references(" in chain.lower():
                    self.builder._facts.migration_foreign_keys.append(
                        MigrationForeignKeyDefinition(
                            file_path=file_path,
                            line_number=line_number,
                            table_name=table_name,
                            columns=[column_name],
                            referenced_table=self.referenced_table_for_column(column_name, chain),
                            referenced_columns=["id"],
                            via_constrained="->constrained(" in chain.lower(),
                            snippet=snippet,
                        ),
                    )

        for match in foreign_for_re.finditer(body):
            model_ref = str(match.group("model") or "")
            explicit_column = str(match.group("column") or "").strip()
            model_name = model_ref.split("\\")[-1].split("::")[0]
            derived_column = explicit_column or f"{self.to_snake_case(model_name)}_id"
            line_number = _line_for(match.start())
            snippet = " ".join(match.group(0).split())[:240]
            chain = str(match.group("chain") or "")
            is_change = "->change(" in chain.lower() or "->change;" in chain.lower() or chain.lower().rstrip().endswith("->change()")
            operation = "change_column" if is_change else "add_column"
            self.builder._facts.migration_table_changes.append(
                MigrationTableChange(
                    file_path=file_path,
                    line_number=line_number,
                    table_name=table_name,
                    operation=operation,
                    column_name=derived_column,
                    column_type="foreignIdFor",
                    snippet=snippet,
                    guard_signals=list(guard_signals),
                ),
            )
            self.builder._facts.migration_foreign_keys.append(
                MigrationForeignKeyDefinition(
                    file_path=file_path,
                    line_number=line_number,
                    table_name=table_name,
                    columns=[derived_column],
                    referenced_table=self.pluralize_table_name(self.to_snake_case(model_name)),
                    referenced_columns=["id"],
                    via_constrained=True,
                    snippet=snippet,
                ),
            )

        for match in index_re.finditer(body):
            line_number = _line_for(match.start())
            columns = self.parse_php_column_argument(str(match.group("args") or ""))
            if not columns:
                continue
            self.builder._facts.migration_indexes.append(
                MigrationIndexDefinition(
                    file_path=file_path,
                    line_number=line_number,
                    table_name=table_name,
                    columns=columns,
                    kind=str(match.group("kind") or "index").lower(),
                    snippet=" ".join(match.group(0).split())[:240],
                ),
            )

        for match in foreign_re.finditer(body):
            line_number = _line_for(match.start())
            args = str(match.group("args") or "")
            chain = str(match.group("chain") or "")
            columns = self.parse_php_column_argument(args)
            if not columns:
                continue
            self.builder._facts.migration_foreign_keys.append(
                MigrationForeignKeyDefinition(
                    file_path=file_path,
                    line_number=line_number,
                    table_name=table_name,
                    columns=columns,
                    referenced_table=self.referenced_table_for_column(columns[0], chain),
                    referenced_columns=self.parse_referenced_columns(chain),
                    via_constrained="->constrained(" in chain.lower(),
                    snippet=" ".join(match.group(0).split())[:240],
                ),
            )

        for match in rename_column_re.finditer(body):
            self.builder._facts.migration_table_changes.append(
                MigrationTableChange(
                    file_path=file_path,
                    line_number=_line_for(match.start()),
                    table_name=table_name,
                    operation="rename_column",
                    column_name=str(match.group("from") or "").strip(),
                    target_name=str(match.group("to") or "").strip(),
                    snippet=" ".join(match.group(0).split())[:240],
                    guard_signals=list(guard_signals),
                ),
            )

        for match in drop_column_re.finditer(body):
            columns = self.parse_php_column_argument(str(match.group("args") or ""))
            line_number = _line_for(match.start())
            for column_name in columns or [None]:
                self.builder._facts.migration_table_changes.append(
                    MigrationTableChange(
                        file_path=file_path,
                        line_number=line_number,
                        table_name=table_name,
                        operation="drop_column",
                        column_name=column_name,
                        snippet=" ".join(match.group(0).split())[:240],
                        guard_signals=list(guard_signals),
                    ),
                )

    def extract_model_attribute_configs(self, file_path: str, content: str) -> None:
        norm = normalize_rel_path(file_path).lower()
        if "/models/" not in f"/{norm}" and "extends model" not in content.lower():
            return

        model_classes = [
            cls
            for cls in (getattr(self.builder._facts, "models", []) or [])
            if normalize_rel_path(str(getattr(cls, "file_path", "") or "")) == normalize_rel_path(file_path)
        ]
        model_name = str(model_classes[0].name) if model_classes else Path(file_path).stem
        model_fqcn = str(model_classes[0].fqcn) if model_classes else None

        prop_re = re.compile(
            r"(?:public|protected|private)\s+\$(hidden|visible|appends|casts)\s*=\s*(\[[\s\S]*?\]);",
            re.IGNORECASE,
        )
        for match in prop_re.finditer(content):
            property_name = str(match.group(1) or "").lower()
            raw_array = str(match.group(2) or "")
            line_number = content.count("\n", 0, match.start()) + 1
            values = self.parse_php_string_arguments(raw_array)
            mapping = self.parse_php_assoc_mapping(raw_array) if property_name == "casts" else {}

            record = ModelAttributeConfig(
                file_path=file_path,
                line_number=line_number,
                model_name=model_name,
                model_fqcn=model_fqcn,
                property_name=property_name,
                values=list(mapping.keys()) if property_name == "casts" else values,
                mapping=mapping,
                snippet=" ".join(match.group(0).split())[:240],
            )
            existing = [
                item
                for item in (self.builder._facts.model_attribute_configs or [])
                if item.file_path == record.file_path
                and item.property_name == record.property_name
                and item.line_number == record.line_number
            ]
            if not existing:
                self.builder._facts.model_attribute_configs.append(record)

    def extract_broadcast_channels(self, file_path: str, content: str) -> None:
        if normalize_rel_path(file_path).lower() != "routes/channels.php":
            return

        block_re = re.compile(
            r"Broadcast::channel\s*\(\s*['\"](?P<name>[^'\"]+)['\"]\s*,\s*function\s*\((?P<params>[^)]*)\)\s*\{",
            re.IGNORECASE,
        )
        arrow_re = re.compile(
            r"Broadcast::channel\s*\(\s*['\"](?P<name>[^'\"]+)['\"]\s*,\s*fn\s*\((?P<params>[^)]*)\)\s*=>\s*(?P<body>[^;]+);",
            re.IGNORECASE,
        )

        for match in block_re.finditer(content):
            open_brace = match.end() - 1
            close_brace = self.find_matching_brace(content, open_brace)
            if close_brace < 0:
                continue
            body = content[open_brace + 1 : close_brace]
            self.builder._facts.broadcast_channels.append(
                self.build_broadcast_channel_fact(
                    file_path=file_path,
                    channel_name=str(match.group("name") or "").strip(),
                    params=str(match.group("params") or ""),
                    body=body,
                    line_number=content.count("\n", 0, match.start()) + 1,
                    snippet=" ".join(match.group(0).split())[:240],
                ),
            )

        for match in arrow_re.finditer(content):
            self.builder._facts.broadcast_channels.append(
                self.build_broadcast_channel_fact(
                    file_path=file_path,
                    channel_name=str(match.group("name") or "").strip(),
                    params=str(match.group("params") or ""),
                    body=str(match.group("body") or ""),
                    line_number=content.count("\n", 0, match.start()) + 1,
                    snippet=" ".join(match.group(0).split())[:240],
                ),
            )

    def build_broadcast_channel_fact(
        self,
        *,
        file_path: str,
        channel_name: str,
        params: str,
        body: str,
        line_number: int,
        snippet: str,
    ) -> BroadcastChannelDefinition:
        parameters = [item.strip() for item in str(params or "").split(",") if item.strip()]
        body_low = str(body or "").lower()
        has_user_parameter = any("$user" in param.lower() or "authuser" in param.lower() for param in parameters)
        has_authorization_logic = any(
            token in body_low
            for token in (
                "$user->",
                "auth::",
                "gate::",
                "can(",
                "===",
                "==",
                "!==",
                "!=",
                "abort_unless",
                "findornew",
                "findorfail",
                "where(",
            )
        )
        authorization_kind = "unknown"
        if "=> true" in snippet.lower() or "return true" in body_low:
            authorization_kind = "allow_all"
        elif "=> false" in snippet.lower() or "return false" in body_low:
            authorization_kind = "deny_all"
        elif has_user_parameter and has_authorization_logic:
            authorization_kind = "guarded"

        return BroadcastChannelDefinition(
            file_path=file_path,
            line_number=line_number,
            channel_name=channel_name,
            parameters=parameters,
            authorization_kind=authorization_kind,
            has_user_parameter=has_user_parameter,
            has_authorization_logic=has_authorization_logic,
            snippet=snippet,
        )

    def extract_routes(self, file_path: str, content: str) -> None:
        """Extract route definitions with inherited group context (middleware/prefix)."""
        route_call = re.compile(
            r"(?:Route::|->)\s*(?P<verb>get|post|put|patch|delete|head|options|any)\s*\(\s*['\"](?P<uri>[^'\"]+)['\"]",
            re.IGNORECASE,
        )
        route_match = re.compile(
            r"(?:Route::|->)\s*match\s*\(\s*\[(?P<methods>[^\]]*)\]\s*,\s*['\"](?P<uri>[^'\"]+)['\"]",
            re.IGNORECASE | re.DOTALL,
        )

        statements = self.iter_route_statements(content)
        group_contexts = self.extract_route_group_contexts(statements)

        for stmt_start, _stmt_end, stmt in statements:
            stmt_l = stmt.lower()

            route_entries: list[tuple[str, str, str, int]] = []
            route_matches = list(route_call.finditer(stmt))
            match_matches = list(route_match.finditer(stmt))
            for m in route_matches:
                fragment = self.route_chain_fragment(stmt, m.start())
                route_entries.append(((m.group("verb") or "").upper(), (m.group("uri") or "").strip(), fragment, m.start()))

            for m in match_matches:
                uri = (m.group("uri") or "").strip()
                methods_blob = m.group("methods") or ""
                methods = re.findall(r"['\"]([A-Za-z]+)['\"]", methods_blob)
                fragment = self.route_chain_fragment(stmt, m.start())
                for meth in methods:
                    route_entries.append((str(meth).upper(), uri, fragment, m.start()))

            if not route_entries:
                continue

            # Ignore group declarations and non-route helper chains.
            if ("->group(" in stmt_l or "route::group(" in stmt_l) and all(m not in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "ANY"} for m, _, _, _ in route_entries):
                continue

            for verb, uri, route_fragment, route_offset in route_entries:
                inherited = self.route_context_for_offset(group_contexts, stmt_start + route_offset)
                inherited_mw = inherited.get("middleware", []) if isinstance(inherited, dict) else []
                inherited_prefixes = inherited.get("prefixes", []) if isinstance(inherited, dict) else []
                controller, action = self.extract_route_handler(route_fragment)
                route_name = self.extract_route_name(route_fragment)
                inline_mw = self.extract_route_middleware(route_fragment)
                inline_prefixes = self.extract_route_prefixes(route_fragment)
                middleware = self.merge_route_tokens(inherited_mw, inline_mw)
                prefixes = [*inherited_prefixes, *inline_prefixes]
                line_number = content.count("\n", 0, stmt_start + route_offset) + 1
                normalized_uri = self.join_route_prefix_and_uri(prefixes, uri)
                route = RouteInfo(
                    method=verb,
                    uri=normalized_uri,
                    name=route_name,
                    controller=controller,
                    action=action,
                    middleware=middleware,
                    file_path=file_path,
                    line_number=line_number,
                    source="static",
                )
                self.builder._facts.routes.append(route)

    def route_chain_fragment(self, text: str, route_call_start: int) -> str:
        """Include fluent modifiers that appear before the concrete route verb."""
        call_start = max(0, int(route_call_start))
        chain_start = text.rfind("Route::", 0, call_start + len("Route::"))
        return self.route_call_fragment(
            text,
            chain_start if chain_start >= 0 else route_call_start,
        )

    def route_call_fragment(self, text: str, start: int) -> str:
        """Return a single route call chain from a grouped route statement."""
        i = max(0, int(start or 0))
        paren = 0
        bracket = 0
        brace = 0
        in_string: str | None = None
        in_line_comment = False
        in_block_comment = False
        while i < len(text):
            ch = text[i]
            nxt = text[i + 1] if i + 1 < len(text) else ""

            if in_line_comment:
                if ch == "\n":
                    in_line_comment = False
                i += 1
                continue
            if in_block_comment:
                if ch == "*" and nxt == "/":
                    in_block_comment = False
                    i += 2
                    continue
                i += 1
                continue
            if in_string:
                if ch == "\\":
                    i += 2
                    continue
                if ch == in_string:
                    in_string = None
                i += 1
                continue
            if ch == "/" and nxt == "/":
                in_line_comment = True
                i += 2
                continue
            if ch == "/" and nxt == "*":
                in_block_comment = True
                i += 2
                continue
            if ch in {"'", '"', "`"}:
                in_string = ch
                i += 1
                continue
            if ch == "(":
                paren += 1
            elif ch == ")":
                paren = max(0, paren - 1)
            elif ch == "[":
                bracket += 1
            elif ch == "]":
                bracket = max(0, bracket - 1)
            elif ch == "{":
                brace += 1
            elif ch == "}":
                brace = max(0, brace - 1)
            elif ch == ";" and paren == 0 and bracket == 0 and brace == 0:
                return text[start : i + 1]
            i += 1
        return text[start:]

    def iter_route_statements(self, content: str) -> list[tuple[int, int, str]]:
        """Return top-level Route statements by tracking braces/parentheses and strings/comments."""
        out: list[tuple[int, int, str]] = []
        i = 0
        n = len(content)

        while i < n:
            start = content.find("Route::", i)
            if start < 0:
                break

            j = start
            paren = 0
            brace = 0
            in_string: str | None = None
            in_line_comment = False
            in_block_comment = False
            done = False

            while j < n:
                ch = content[j]
                nxt = content[j + 1] if j + 1 < n else ""

                if in_line_comment:
                    if ch == "\n":
                        in_line_comment = False
                    j += 1
                    continue

                if in_block_comment:
                    if ch == "*" and nxt == "/":
                        in_block_comment = False
                        j += 2
                        continue
                    j += 1
                    continue

                if in_string:
                    if ch == "\\":
                        j += 2
                        continue
                    if ch == in_string:
                        in_string = None
                    j += 1
                    continue

                if ch == "/" and nxt == "/":
                    in_line_comment = True
                    j += 2
                    continue

                if ch == "/" and nxt == "*":
                    in_block_comment = True
                    j += 2
                    continue

                if ch in {"'", '"', "`"}:
                    in_string = ch
                    j += 1
                    continue

                if ch == "(":
                    paren += 1
                elif ch == ")":
                    paren = max(0, paren - 1)
                elif ch == "{":
                    brace += 1
                elif ch == "}":
                    brace = max(0, brace - 1)
                elif ch == ";" and paren == 0 and brace == 0:
                    end = j + 1
                    out.append((start, end, content[start:end]))
                    i = end
                    done = True
                    break

                j += 1

            if not done:
                break

        return out

    def extract_route_group_contexts(self, statements: list[tuple[int, int, str]]) -> list[dict]:
        """Extract every nested route-group range and its middleware/prefix context."""
        groups: list[dict] = []
        for stmt_start, _stmt_end, stmt in statements:
            if "group" not in stmt.lower():
                continue

            for route_start in (match.start() for match in re.finditer(r"Route::", stmt, re.IGNORECASE)):
                window = stmt[route_start : route_start + 4_000]
                group_header = re.search(
                    r"^Route::(?:(?!;)[\s\S])*?\bgroup\s*\(\s*"
                    r"(?:(?!;|\bfunction\b)[\s\S])*?"
                    r"(?:static\s+)?function\s*\([^)]*\)\s*"
                    r"(?:use\s*\([^)]*\)\s*)?(?::\s*[^\{]+)?\{",
                    window,
                    re.IGNORECASE,
                )
                if not group_header:
                    continue
                open_brace = route_start + group_header.end() - 1
                if "{" in stmt[route_start:open_brace]:
                    continue
                close_brace = self.find_matching_brace(stmt, open_brace)
                if close_brace <= open_brace:
                    continue

                header = stmt[route_start:open_brace]
                groups.append(
                    {
                        "start": stmt_start + open_brace,
                        "end": stmt_start + close_brace,
                        "middleware": self.extract_route_middleware(header),
                        "prefixes": self.extract_route_prefixes(header),
                    },
                )

        unique = {
            (int(group["start"]), int(group["end"])): group
            for group in groups
        }
        return sorted(unique.values(), key=lambda g: (int(g["start"]), int(g["end"])))

    def route_context_for_offset(self, groups: list[dict], offset: int) -> dict:
        middleware: list[str] = []
        prefixes: list[str] = []
        for g in groups:
            start = int(g.get("start", -1))
            end = int(g.get("end", -1))
            if start <= offset <= end:
                middleware = self.merge_route_tokens(middleware, [str(x) for x in (g.get("middleware") or [])])
                prefixes.extend([str(x) for x in (g.get("prefixes") or []) if str(x).strip()])
        return {"middleware": middleware, "prefixes": prefixes}

    def extract_route_middleware(self, text: str) -> list[str]:
        out: list[str] = []
        chain_pat = re.compile(r"(?:Route::|->)\s*middleware\s*\((?P<arg>.*?)\)", re.IGNORECASE | re.DOTALL)
        for m in chain_pat.finditer(text or ""):
            arg = m.group("arg") or ""
            vals = re.findall(r"['\"]([^'\"]+)['\"]", arg)
            out = self.merge_route_tokens(out, vals)

        legacy_pat = re.compile(
            r"['\"]middleware['\"]\s*=>\s*(?P<arg>\[[^\]]*\]|['\"][^'\"]+['\"])",
            re.IGNORECASE | re.DOTALL,
        )
        for m in legacy_pat.finditer(text or ""):
            arg = m.group("arg") or ""
            vals = re.findall(r"['\"]([^'\"]+)['\"]", arg)
            out = self.merge_route_tokens(out, vals)

        removal_pat = re.compile(
            r"->\s*withoutMiddleware\s*\((?P<arg>.*?)\)",
            re.IGNORECASE | re.DOTALL,
        )
        for match in removal_pat.finditer(text or ""):
            arg = match.group("arg") or ""
            for middleware_name in re.findall(
                r"(?:['\"]([^'\"]+)['\"]|(?:\\?[A-Za-z_][\\A-Za-z0-9_]*\\)?(VerifyCsrfToken|ValidateCsrfToken)\s*::\s*class)",
                arg,
                re.IGNORECASE,
            ):
                value = next((part for part in middleware_name if part), "")
                if value:
                    out = self.merge_route_tokens(out, [f"without:{value.lower()}"])
        return out

    def extract_route_prefixes(self, text: str) -> list[str]:
        out: list[str] = []
        chain_pat = re.compile(r"(?:Route::|->)\s*prefix\s*\((?P<arg>.*?)\)", re.IGNORECASE | re.DOTALL)
        for m in chain_pat.finditer(text or ""):
            arg = (m.group("arg") or "").strip()
            literal = re.fullmatch(r"['\"](?P<value>[^'\"]+)['\"]", arg)
            if literal:
                out.append(literal.group("value"))

        legacy_pat = re.compile(
            r"['\"]prefix['\"]\s*=>\s*['\"](?P<pfx>[^'\"]+)['\"]",
            re.IGNORECASE | re.DOTALL,
        )
        for m in legacy_pat.finditer(text or ""):
            pfx = (m.group("pfx") or "").strip()
            if pfx:
                out.append(pfx)
        return out

    def extract_route_name(self, text: str) -> str | None:
        m = re.search(r"->\s*name\s*\(\s*['\"]([^'\"]+)['\"]\s*\)", text or "", flags=re.IGNORECASE)
        if not m:
            return None
        name = (m.group(1) or "").strip()
        return name or None

    def extract_route_handler(self, text: str) -> tuple[str, str]:
        arr = re.search(
            r"\[\s*([A-Za-z0-9_\\]+)::class\s*,\s*['\"]([A-Za-z0-9_]+)['\"]\s*\]",
            text or "",
            flags=re.IGNORECASE | re.DOTALL,
        )
        if arr:
            return ((arr.group(1) or "").strip(), (arr.group(2) or "").strip())

        legacy = re.search(
            r",\s*['\"]([A-Za-z0-9_\\]+)@([A-Za-z0-9_]+)['\"]",
            text or "",
            flags=re.IGNORECASE | re.DOTALL,
        )
        if legacy:
            return ((legacy.group(1) or "").strip(), (legacy.group(2) or "").strip())

        inv = re.search(
            r",\s*([A-Za-z0-9_\\]+)::class\s*[\),]",
            text or "",
            flags=re.IGNORECASE | re.DOTALL,
        )
        if inv:
            return ((inv.group(1) or "").strip(), "__invoke")

        return ("", "")

    def enrich_route_registration_context(self) -> None:
        """Resolve custom route registration and CSRF-bearing middleware groups."""
        registrations: dict[str, set[str]] = {"web": set(), "api": set()}
        csrf_groups: set[str] = {"web"}
        global_csrf = False

        named_registration = re.compile(
            r"\b(?P<role>web|api)\s*:\s*(?:(?P<base>base_path)\s*\(\s*)?"
            r"(?:(?P<dir>__DIR__)\s*\.\s*)?['\"](?P<path>[^'\"]+\.php)['\"]",
            re.IGNORECASE,
        )
        middleware_registration = re.compile(
            r"Route::middleware\s*\((?P<middleware>.*?)\)\s*->\s*group\s*\(\s*"
            r"(?:(?P<base>base_path)\s*\(\s*)?(?:(?P<dir>__DIR__)\s*\.\s*)?"
            r"['\"](?P<path>[^'\"]+\.php)['\"]",
            re.IGNORECASE | re.DOTALL,
        )
        legacy_registration = re.compile(
            r"Route::group\s*\(\s*\[(?P<options>.*?)\]\s*,\s*"
            r"(?:(?P<base>base_path)\s*\(\s*)?(?:(?P<dir>__DIR__)\s*\.\s*)?"
            r"['\"](?P<path>[^'\"]+\.php)['\"]",
            re.IGNORECASE | re.DOTALL,
        )

        def _registered_path(registrar: str, raw: str, dir_relative: bool) -> str:
            cleaned = normalize_rel_path(raw).strip()
            if dir_relative:
                parent = posixpath.dirname(normalize_rel_path(registrar))
                cleaned = posixpath.normpath(posixpath.join(parent, cleaned.lstrip("/")))
            return normalize_rel_path(cleaned).lstrip("./").lower()

        def _record(role: str, registrar: str, match) -> None:
            raw = str(match.group("path") or "")
            resolved = _registered_path(registrar, raw, bool(match.groupdict().get("dir")))
            if resolved:
                registrations[role].add(resolved)

        for rel_path in getattr(self.builder._facts, "files", []) or []:
            if not str(rel_path or "").lower().endswith(".php"):
                continue
            content = self.builder._read_project_file(str(rel_path))
            low = content.lower()
            for match in named_registration.finditer(content):
                role = str(match.group("role") or "").lower()
                _record(role, str(rel_path), match)
            for match in middleware_registration.finditer(content):
                middleware_values = {
                    value.lower()
                    for value in re.findall(r"['\"]([^'\"]+)['\"]", match.group("middleware") or "")
                }
                role = "api" if "api" in middleware_values else "web" if "web" in middleware_values else ""
                if role:
                    _record(role, str(rel_path), match)
            for match in legacy_registration.finditer(content):
                options = match.group("options") or ""
                middleware_match = re.search(
                    r"['\"]middleware['\"]\s*=>\s*(?:\[(?P<array>.*?)\]|['\"](?P<single>[^'\"]+)['\"])",
                    options,
                    re.IGNORECASE | re.DOTALL,
                )
                values = set()
                if middleware_match:
                    values = {
                        value.lower()
                        for value in re.findall(
                            r"['\"]([^'\"]+)['\"]",
                            middleware_match.group("array") or middleware_match.group("single") or "",
                        )
                    }
                role = "api" if "api" in values else "web" if "web" in values else ""
                if role:
                    _record(role, str(rel_path), match)

            # Custom middleware groups in Kernel.php or Laravel 11 bootstrap.
            group_patterns = (
                r"->group\s*\(\s*['\"](?P<name>[A-Za-z0-9_.-]+)['\"]\s*,\s*\[(?P<body>.*?)\]",
                r"['\"](?P<name>[A-Za-z0-9_.-]+)['\"]\s*=>\s*\[(?P<body>.*?)\]",
            )
            for group_pattern in group_patterns:
                for group_match in re.finditer(group_pattern, content, re.IGNORECASE | re.DOTALL):
                    if re.search(
                        r"(?:Verify|Validate)CsrfToken\s*::\s*class",
                        group_match.group("body") or "",
                        re.IGNORECASE,
                    ):
                        csrf_groups.add(str(group_match.group("name") or "").lower())
            if re.search(
                r"\$middleware\s*->\s*(?:append|prepend)\s*\(\s*(?:Verify|Validate)CsrfToken\s*::\s*class",
                content,
                re.IGNORECASE,
            ):
                global_csrf = True
            if "$middlewaregroups" not in low and re.search(
                r"(?:protected|public)\s+\$middleware\s*=\s*\[[^;]*?(?:Verify|Validate)CsrfToken\s*::\s*class",
                content,
                re.IGNORECASE | re.DOTALL,
            ):
                global_csrf = True

        for route in getattr(self.builder._facts, "routes", []) or []:
            route_path = normalize_rel_path(str(route.file_path or "")).lower()
            for role, registered_paths in registrations.items():
                if not any(
                    route_path == candidate or route_path.endswith("/" + candidate)
                    for candidate in registered_paths
                ):
                    continue
                middleware = list(route.middleware or [])
                if role not in {str(item or "").lower() for item in middleware}:
                    middleware.append(role)
                route.middleware = middleware
            middleware = list(route.middleware or [])
            middleware_names = {str(item or "").split(":", 1)[0].lower() for item in middleware}
            if global_csrf or middleware_names.intersection(csrf_groups):
                if "verifycsrftoken" not in {str(item or "").lower() for item in middleware}:
                    middleware.append("verifycsrftoken")
                route.middleware = middleware

    @staticmethod
    def looks_like_route_source(rel_path: str, content: str) -> bool:
        norm = normalize_rel_path(rel_path).lower()
        if "/routes/" in f"/{norm}" or norm.startswith("routes/"):
            return True
        low = (content or "").lower()
        return bool(
            "route::" in low
            or "broadcast::channel" in low
            or re.search(r"\$(?:router|route)\s*->\s*(?:get|post|put|patch|delete|match|any)\s*\(", low)
        )

    def parse_php_string_arguments(self, text: str) -> list[str]:
        values = [str(item) for item in re.findall(r"['\"]([A-Za-z0-9_\.:-]+)['\"]", str(text or ""))]
        seen: list[str] = []
        for value in values:
            if value not in seen:
                seen.append(value)
        return seen

    def parse_php_assoc_mapping(self, text: str) -> dict[str, str]:
        mapping: dict[str, str] = {}
        pattern = re.compile(r"['\"]([A-Za-z0-9_\.:-]+)['\"]\s*=>\s*([^,\]]+)", re.IGNORECASE)
        for key, raw_value in pattern.findall(str(text or "")):
            value = " ".join(str(raw_value or "").strip().split())
            mapping[str(key)] = value.strip("'\"")
        return mapping

    def parse_php_column_argument(self, text: str) -> list[str]:
        value = str(text or "").strip()
        if not value:
            return []
        if value.startswith("["):
            return self.parse_php_string_arguments(value)
        return self.parse_php_string_arguments(value)[:1]

    def referenced_table_for_column(self, column_name: str, chain: str) -> str | None:
        text = str(chain or "")
        match = re.search(r"->(?:on|constrained)\(\s*['\"]([^'\"]+)['\"]", text, re.IGNORECASE)
        if match:
            return str(match.group(1) or "").strip()
        if column_name.endswith("_id"):
            return self.pluralize_table_name(column_name[:-3])
        return None

    def parse_referenced_columns(self, chain: str) -> list[str]:
        cols = re.findall(r"->references\(\s*['\"]([^'\"]+)['\"]", str(chain or ""), re.IGNORECASE)
        return [str(col) for col in cols] or ["id"]

    def to_snake_case(self, name: str) -> str:
        text = str(name or "").strip()
        if not text:
            return ""
        text = text.split("\\")[-1]
        text = re.sub(r"(.)([A-Z][a-z]+)", r"\1_\2", text)
        text = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", text)
        return text.replace("-", "_").lower()

    def pluralize_table_name(self, name: str) -> str:
        text = str(name or "").strip().lower()
        if not text:
            return ""
        if text.endswith("y") and len(text) > 1 and text[-2] not in "aeiou":
            return f"{text[:-1]}ies"
        if text.endswith(("s", "x", "z", "ch", "sh")):
            return f"{text}es"
        return f"{text}s"

    @staticmethod
    def merge_route_tokens(base: list[str], incoming: list[str]) -> list[str]:
        out: list[str] = [str(x).strip() for x in (base or []) if str(x).strip()]
        seen = {x.lower() for x in out}
        for tok in incoming or []:
            s = str(tok or "").strip()
            if not s:
                continue
            key = s.lower()
            if key in seen:
                continue
            seen.add(key)
            out.append(s)
        return out

    @staticmethod
    def join_route_prefix_and_uri(prefixes: list[str], uri: str) -> str:
        raw_uri = str(uri or "").strip()
        if not raw_uri:
            raw_uri = "/"
        if raw_uri.startswith("http://") or raw_uri.startswith("https://"):
            return raw_uri

        parts: list[str] = []
        for p in prefixes or []:
            s = str(p or "").strip().strip("/")
            if s:
                parts.append(s)

        u = raw_uri.strip().strip("/")
        if u:
            parts.append(u)

        if not parts:
            return "/"
        return "/" + "/".join(parts)

    @staticmethod
    def find_matching_brace(text: str, open_idx: int) -> int:
        depth = 0
        in_string: str | None = None
        in_line_comment = False
        in_block_comment = False
        i = open_idx

        while i < len(text):
            ch = text[i]
            nxt = text[i + 1] if i + 1 < len(text) else ""

            if in_line_comment:
                if ch == "\n":
                    in_line_comment = False
                i += 1
                continue
            if in_block_comment:
                if ch == "*" and nxt == "/":
                    in_block_comment = False
                    i += 2
                    continue
                i += 1
                continue
            if in_string:
                if ch == "\\":
                    i += 2
                    continue
                if ch == in_string:
                    in_string = None
                i += 1
                continue

            if ch == "/" and nxt == "/":
                in_line_comment = True
                i += 2
                continue
            if ch == "/" and nxt == "*":
                in_block_comment = True
                i += 2
                continue
            if ch in {"'", '"', "`"}:
                in_string = ch
                i += 1
                continue

            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return i
            i += 1

        return -1
